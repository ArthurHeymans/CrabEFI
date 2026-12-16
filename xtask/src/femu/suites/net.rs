//! Intel e1000, igb and i40e validation
//! suite running the real CrabEFI ELF + `net-test.efi` in `femu`.

use std::collections::VecDeque;

use femu_bus::Clock;
use femu_net::mac::RetainedRing;
use femu_net::{
    IntelGbE, IntelGbEConfig, LinkMode, MacFamily, MeMode, NvmBank, UlpBoot, WireBackend,
};
use femu_nvme::{Nvme, NvmeConfig, NvmeNamespaceConfig};
use femu_pc::test_board::TestBoard;
use femu_pci::Bdf;

use crate::femu::{Build, BuiltProfile, Expect, Milestone, Profile, ProfileOutcome, Suite};

const RAM_BYTES: usize = 128 * 1024 * 1024;
const NET_MAX_INSTRUCTIONS: u64 = 180_000_000;
const TEST_MAC: [u8; 6] = [0x00, 0x16, 0x3E, 0x52, 0x54, 0x01];
const GATEWAY_MAC: [u8; 6] = [0x52, 0x55, 0x0A, 0x00, 0x02, 0x02];
const GATEWAY_IP: [u8; 4] = [10, 0, 2, 2];

pub(crate) const DEFAULT_EFI_APP: &str =
    "test-apps/net-test/target/x86_64-unknown-uefi/release/net-test.efi";

pub(crate) const SUITE: Suite = Suite {
    name: "net",
    description: "Intel e1000, igb and i40e: SNP, diskless DHCP/TFTP boot and fault recovery",
    build: Build::NetBoot,
    efi_app: Some(DEFAULT_EFI_APP),
    profiles: PROFILES,
};

/// Virtual Ethernet peer that answers IPv4 ARP requests for `10.0.2.2`.
struct ArpResponderWire {
    rx: VecDeque<Vec<u8>>,
}

impl ArpResponderWire {
    fn new() -> Self {
        Self {
            rx: VecDeque::new(),
        }
    }
}

impl WireBackend for ArpResponderWire {
    fn link_up(&self) -> bool {
        true
    }

    fn on_tx(&mut self, frame: &[u8]) {
        if frame.len() < 42 || frame[12..14] != [0x08, 0x06] {
            return;
        }
        let arp = &frame[14..42];
        if arp[0..8] != [0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01] {
            return;
        }
        if arp[24..28] != GATEWAY_IP {
            return;
        }
        let sender_mac = &arp[8..14];
        let sender_ip = &arp[14..18];

        let mut reply = Vec::with_capacity(60);
        reply.extend_from_slice(sender_mac);
        reply.extend_from_slice(&GATEWAY_MAC);
        reply.extend_from_slice(&[0x08, 0x06]);
        reply.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x02]);
        reply.extend_from_slice(&GATEWAY_MAC);
        reply.extend_from_slice(&GATEWAY_IP);
        reply.extend_from_slice(sender_mac);
        reply.extend_from_slice(sender_ip);
        reply.resize(60, 0);
        self.rx.push_back(reply);
    }

    fn poll_rx(&mut self) -> Option<Vec<u8>> {
        self.rx.pop_front()
    }
}

fn build_net_profile(clock: Clock, esp: &[u8], config: IntelGbEConfig) -> BuiltProfile {
    build_snp(
        clock,
        esp,
        IntelGbE::new(config, Box::new(ArpResponderWire::new())),
        2,
    )
}

fn build_snp(clock: Clock, esp: &[u8], nic: IntelGbE, expected_resets: u64) -> BuiltProfile {
    gbe_profile(clock, esp, nic, Some(expected_resets))
}

fn snp_board(clock: Clock, esp: &[u8]) -> TestBoard {
    let mut board = TestBoard::new(RAM_BYTES, clock.clone());

    let nvme = Nvme::with_config(
        NvmeConfig::strict(),
        vec![NvmeNamespaceConfig::new_512(1, esp.to_vec())],
        Some(clock),
    );
    board.pci.add_endpoint(Bdf::new(0, 0x04, 0), Box::new(nvme));

    board
}

fn gbe_profile(clock: Clock, esp: &[u8], nic: IntelGbE, success: Option<u64>) -> BuiltProfile {
    let mut board = snp_board(clock, esp);
    let nic_bdf = Bdf::new(0, 0x19, 0);
    board.pci.add_endpoint(nic_bdf, Box::new(nic));

    BuiltProfile {
        check: Some(Box::new(move |board| {
            let mut errors = Vec::new();
            let mut tx = 0u64;
            let mut rx = 0u64;
            let mut resets = 0u64;

            match board
                .pci
                .endpoint(nic_bdf)
                .and_then(|ep| ep.as_any().downcast_ref::<IntelGbE>())
            {
                Some(gbe) => {
                    tx = gbe.tx_frames();
                    rx = gbe.rx_frames();
                    resets = gbe.resets();
                    // Initial bring-up and SNP Reset. Only a retained descriptor
                    // cache also requires a reset at the intermediate restart.
                    if let Some(expected_resets) = success
                        && resets != expected_resets
                    {
                        errors.push(format!("expected {expected_resets} resets, got {resets}"));
                    }
                    // Initial ARP, 70 full round trips and a post-restart ARP.
                    if success.is_none() && (tx != 0 || rx != 0) {
                        errors.push("unexpected traffic after failed bring-up".into());
                    }
                    if success.is_some() && tx < 72 {
                        errors.push(format!("expected >= 72 TX frames, got {tx}"));
                    }
                    if success.is_some() && rx < 72 {
                        errors.push(format!("expected >= 72 RX frames (ARP replies), got {rx}"));
                    }
                    if gbe.ulp_active() {
                        errors.push("expected SPT ULP inactive after bring-up".into());
                    }
                    if let Err(issues) = gbe.check_quiesced() {
                        for issue in issues {
                            errors.push(format!("NIC not quiesced after Stop(): {issue}"));
                        }
                    }
                }
                None => errors.push(format!("missing IntelGbE endpoint at {nic_bdf}")),
            }

            ProfileOutcome {
                metrics: vec![
                    ("tx", tx.to_string()),
                    ("rx", rx.to_string()),
                    ("resets", resets.to_string()),
                ],
                errors,
            }
        })),
        ..BuiltProfile::new(board)
    }
}

fn build_82573l(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Discrete82573L).with_mac(TEST_MAC),
    )
}

fn build_82566mm(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Ich8).with_mac(TEST_MAC),
    )
}

fn build_82567lm(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Ich9).with_mac(TEST_MAC),
    )
}

fn build_ich9_bm(clock: Clock, esp: &[u8]) -> BuiltProfile {
    let config = IntelGbEConfig::new(MacFamily::Ich9)
        .with_device_id(0x10e5)
        .with_mac(TEST_MAC)
        .with_fwsm_rspciphy(false);
    let nic = IntelGbE::new(config, Box::new(ArpResponderWire::new()))
        .with_powered_down_phy()
        .with_firmware_hold(3)
        .with_negotiation_delay(5);
    build_snp(clock, esp, nic, 2)
}

fn build_retained(clock: Clock, esp: &[u8], ring: RetainedRing) -> BuiltProfile {
    let config = IntelGbEConfig::new(MacFamily::Spt {
        ulp: UlpBoot::Disabled,
        me: MeMode::Absent,
    })
    .with_mac(TEST_MAC);
    let nic = IntelGbE::new(config, Box::new(ArpResponderWire::new())).with_retained_ring(ring);
    build_snp(clock, esp, nic, 3)
}

fn gbe_pxe(clock: Clock, app: &[u8], family: MacFamily) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock);
    let wire = femu_net::PxeWire::new(femu_net::PxeConfig::new("bootx64.efi", app.to_vec()));
    let nic = IntelGbE::new(
        IntelGbEConfig::new(family).with_mac(TEST_MAC),
        Box::new(wire),
    );
    board.pci.add_endpoint(Bdf::new(0, 0x19, 0), Box::new(nic));
    BuiltProfile::new(board)
}

fn build_82567lm_flash_bank1(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Ich9)
            .with_mac(TEST_MAC)
            .with_ral0_preloaded(false)
            .with_active_nvm_bank(NvmBank::Bank1),
    )
}

fn build_82577lm(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Pch).with_mac(TEST_MAC),
    )
}

fn build_82579lm(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Pch2).with_mac(TEST_MAC),
    )
}

fn build_82579lm_100m(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Pch2)
            .with_mac(TEST_MAC)
            .with_link(LinkMode::Speed100Full),
    )
}

fn build_82579lm_10m(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Pch2)
            .with_mac(TEST_MAC)
            .with_link(LinkMode::Speed10Full),
    )
}

fn build_82579lm_amt_block(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Pch2)
            .with_mac(TEST_MAC)
            .with_fwsm_rspciphy(false),
    )
}

fn build_i217lm(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Lpt).with_mac(TEST_MAC),
    )
}

fn build_i219lm_ulp(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Spt {
            ulp: UlpBoot::Active,
            me: MeMode::Absent,
        })
        .with_device_id(0x156F)
        .with_mac(TEST_MAC)
        .with_ral0_preloaded(false)
        .with_active_nvm_bank(NvmBank::Bank1),
    )
}

fn build_i219v_me_ulp(clock: Clock, esp: &[u8]) -> BuiltProfile {
    build_net_profile(
        clock,
        esp,
        IntelGbEConfig::new(MacFamily::Spt {
            ulp: UlpBoot::Active,
            me: MeMode::Present,
        })
        .with_device_id(0x1570)
        .with_mac(TEST_MAC),
    )
}

const NET_MILESTONE: Milestone = Milestone::SerialMarkers {
    pass: &["NET-TEST PASS: all SNP checks passed"],
    fail: &["NET-TEST FAIL", "PANIC"],
};

const NET_EXPECT: Expect = Expect::markers(&[
    "NET-TEST: header_size=14 ARP round-trip OK",
    "NET-TEST: 70-frame TX/RX wraparound OK",
    "NET-TEST: Shutdown -> Initialize TX/RX OK",
    "NET-TEST PASS: all SNP checks passed",
])
.with_forbidden(&["NET-TEST FAIL", "PANIC"])
.with_max_instructions(NET_MAX_INSTRUCTIONS);

const fn pxe(name: &'static str, build: fn(Clock, &[u8]) -> BuiltProfile) -> Profile {
    Profile {
        name,
        milestone: Milestone::SerialMarkers {
            pass: &["NET-TEST: starting SNP end-to-end check"],
            fail: &["PANIC", "net-boot: NIC 0 failed"],
        },
        expect: Expect::markers(&[
            "net-boot: DHCP OFFER",
            "net-boot: downloaded tftp://10.0.2.2/bootx64.efi",
            "NET-TEST: starting SNP end-to-end check",
        ])
        .with_max_instructions(NET_MAX_INSTRUCTIONS),
        needs_esp: false,
        build,
    }
}

const INIT_ERROR: &str = "NET-TEST: Initialize DEVICE_ERROR, stopped cleanly";
const NO_LINK: &str = "NET-TEST: link timeout, stopped cleanly";

const fn negative(
    name: &'static str,
    markers: &'static [&'static str],
    build: fn(Clock, &[u8]) -> BuiltProfile,
) -> Profile {
    Profile {
        name,
        milestone: Milestone::SerialMarkers {
            pass: markers,
            fail: &["PANIC", "NET-TEST PASS"],
        },
        expect: Expect::markers(markers).with_max_instructions(NET_MAX_INSTRUCTIONS),
        needs_esp: true,
        build,
    }
}

const fn snp(name: &'static str, build: fn(Clock, &[u8]) -> BuiltProfile) -> Profile {
    Profile {
        name,
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build,
    }
}

fn discrete(clock: Clock, esp: &[u8], family: MacFamily, preload: bool) -> BuiltProfile {
    let config = IntelGbEConfig::new(family)
        .with_mac(TEST_MAC)
        .with_ral0_preloaded(preload);
    let nic = IntelGbE::new(config, Box::new(ArpResponderWire::new()));
    let resets = if family == MacFamily::Discrete82540Em {
        6
    } else {
        2
    };
    build_snp(clock, esp, nic, resets)
}

fn rejected(clock: Clock, esp: &[u8], config: IntelGbEConfig) -> BuiltProfile {
    gbe_profile(
        clock,
        esp,
        IntelGbE::new(config, Box::new(ArpResponderWire::new())),
        None,
    )
}

// Exercise every alternate PCI identity with real SNP traffic, not just a
// lookup. Primary IDs also have dedicated bring-up and fault profiles below.
macro_rules! integrated {
    ($family:expr, $id:literal) => {
        snp(concat!("intel-", stringify!($id)), |clock, esp| {
            build_net_profile(
                clock,
                esp,
                IntelGbEConfig::new($family)
                    .with_device_id($id)
                    .with_mac(TEST_MAC),
            )
        })
    };
}

const SPT: MacFamily = MacFamily::Spt {
    ulp: UlpBoot::Disabled,
    me: MeMode::Absent,
};

fn stalled_queue(clock: Clock, esp: &[u8], engine: femu_net::ring::Engine) -> BuiltProfile {
    let nic = IntelGbE::new(
        IntelGbEConfig::new(MacFamily::DiscreteI210),
        Box::new(ArpResponderWire::new()),
    )
    .with_stalled_queue(engine);
    gbe_profile(clock, esp, nic, None)
}

use femu_i40e::{Fault, I40e};

fn i40e(clock: Clock, esp: &[u8], id: u16, fault: Fault) -> BuiltProfile {
    let mut board = snp_board(clock, esp);
    let bdf = Bdf::new(0, 0x19, 0);
    let nic = I40e::new(id, TEST_MAC, Box::new(ArpResponderWire::new())).with_fault(fault);
    board.pci.add_endpoint(bdf, Box::new(nic));
    BuiltProfile {
        check: Some(Box::new(move |board| {
            let Some(nic) = board
                .pci
                .endpoint(bdf)
                .and_then(|ep| ep.as_any().downcast_ref::<I40e>())
            else {
                return ProfileOutcome {
                    errors: vec![format!("missing i40e endpoint at {bdf}")],
                    ..Default::default()
                };
            };
            let stats = nic.stats();
            let mut errors = Vec::new();
            if fault != Fault::None && !stats.injected {
                errors.push(format!("did not reach {fault:?}"));
            }
            if fault == Fault::None && stats.resets != 6 {
                errors.push(format!("incomplete i40e lifecycle: {stats:?}"));
            }
            let expected = match fault {
                Fault::None => (72, 72),
                Fault::TxDisable | Fault::RxDisable => (71, 71),
                Fault::RxError => (1, 1),
                _ => (0, 0),
            };
            if (stats.tx, stats.rx) != expected {
                errors.push(format!("expected TX/RX {expected:?}, got {stats:?}"));
            }
            if !nic.quiesced() {
                errors.push("live PF queues, HMC, interrupts or BME".into());
            }
            ProfileOutcome {
                metrics: vec![
                    ("commands", stats.commands.to_string()),
                    ("tx", stats.tx.to_string()),
                    ("rx", stats.rx.to_string()),
                    ("resets", stats.resets.to_string()),
                ],
                errors,
            }
        })),
        ..BuiltProfile::new(board)
    }
}

macro_rules! pf {
    ($id:literal) => {
        snp(concat!("i40e-", stringify!($id)), |c, e| {
            i40e(c, e, $id, Fault::None)
        })
    };
    ($fault:ident, $marker:expr) => {
        negative(concat!("i40e-", stringify!($fault)), &[$marker], |c, e| {
            i40e(c, e, 0x1572, Fault::$fault)
        })
    };
}

fn i40e_pxe(clock: Clock, app: &[u8]) -> BuiltProfile {
    let mut board = TestBoard::new(RAM_BYTES, clock);
    let wire = femu_net::PxeWire::new(femu_net::PxeConfig::new("bootx64.efi", app.to_vec()));
    board.pci.add_endpoint(
        Bdf::new(0, 0x19, 0),
        Box::new(I40e::new(0x1572, TEST_MAC, Box::new(wire))),
    );
    BuiltProfile::new(board)
}

const PROFILES: &[Profile] = &[
    pf!(0x1572),
    pf!(0x1583),
    pf!(0x1584),
    pf!(0x1585),
    pf!(0x1586),
    pf!(0x1589),
    pf!(0x158a),
    pf!(0x158b),
    pf!(0x15ff),
    pf!(0x0cf8),
    pf!(0x0d58),
    pf!(0x0dd2),
    pf!(0x101f),
    pf!(0x104e),
    pf!(0x104f),
    pf!(0x37ce),
    pf!(0x37cf),
    pf!(0x37d0),
    pf!(0x37d1),
    pf!(0x37d2),
    pf!(0x37d3),
    pxe("i40e-pxe", i40e_pxe),
    pf!(FirmwareNotReady, INIT_ERROR),
    pf!(PfReset, INIT_ERROR),
    pf!(AdminTimeout, INIT_ERROR),
    pf!(AdminError, INIT_ERROR),
    pf!(MissingVsi, INIT_ERROR),
    pf!(InvalidHandle, INIT_ERROR),
    pf!(RejectMapping, INIT_ERROR),
    pf!(NoFilterSpace, INIT_ERROR),
    pf!(RejectPromisc, INIT_ERROR),
    pf!(TxEnable, INIT_ERROR),
    pf!(RxEnable, INIT_ERROR),
    pf!(NoLink, NO_LINK),
    pf!(TxDisable, "NET-TEST: Shutdown DEVICE_ERROR"),
    pf!(RxDisable, "NET-TEST: Shutdown DEVICE_ERROR"),
    pf!(TxStall, "NET-TEST: ARP timeout, stopped cleanly"),
    pf!(RxError, "NET-TEST: ARP timeout, stopped cleanly"),
    integrated!(MacFamily::Ich8, 0x104a),
    integrated!(MacFamily::Ich8, 0x104b),
    integrated!(MacFamily::Ich8, 0x104d),
    integrated!(MacFamily::Ich9, 0x10bf),
    integrated!(MacFamily::Ich9, 0x10cb),
    integrated!(MacFamily::Ich9, 0x10bd),
    integrated!(MacFamily::Ich9, 0x294c),
    integrated!(MacFamily::Pch, 0x10eb),
    integrated!(MacFamily::Pch, 0x10ef),
    integrated!(MacFamily::Pch, 0x10f0),
    integrated!(MacFamily::Pch2, 0x1503),
    integrated!(MacFamily::Lpt, 0x153b),
    integrated!(SPT, 0x15b7),
    integrated!(SPT, 0x15b8),
    integrated!(SPT, 0x15d7),
    integrated!(SPT, 0x15d8),
    integrated!(SPT, 0x15e3),
    integrated!(SPT, 0x15d6),
    snp("82576", |c, e| {
        discrete(c, e, MacFamily::Discrete82576, true)
    }),
    snp("82576-eerd", |c, e| {
        discrete(c, e, MacFamily::Discrete82576, false)
    }),
    snp("i350", |c, e| discrete(c, e, MacFamily::DiscreteI350, true)),
    snp("i350-eerd", |c, e| {
        discrete(c, e, MacFamily::DiscreteI350, false)
    }),
    snp("i210", |c, e| discrete(c, e, MacFamily::DiscreteI210, true)),
    snp("i210-eerd", |c, e| {
        discrete(c, e, MacFamily::DiscreteI210, false)
    }),
    snp("i210-flashless", |c, e| {
        discrete(c, e, MacFamily::DiscreteI210Flashless, true)
    }),
    snp("i211", |c, e| discrete(c, e, MacFamily::DiscreteI211, true)),
    negative("i210-rx-stall", &[INIT_ERROR], |c, e| {
        stalled_queue(c, e, femu_net::ring::Engine::Rx)
    }),
    negative("i210-tx-stall", &[INIT_ERROR], |c, e| {
        stalled_queue(c, e, femu_net::ring::Engine::Tx)
    }),
    negative(
        "i211-no-mac",
        &["NET-TEST FAIL: no SimpleNetworkProtocol handles found"],
        |c, e| {
            rejected(
                c,
                e,
                IntelGbEConfig::new(MacFamily::DiscreteI211).with_ral0_preloaded(false),
            )
        },
    ),
    negative("i350-no-link", &[NO_LINK], |c, e| {
        rejected(
            c,
            e,
            IntelGbEConfig::new(MacFamily::DiscreteI350).with_link(LinkMode::Down),
        )
    }),
    pxe("i210-pxe", |c, a| gbe_pxe(c, a, MacFamily::DiscreteI210)),
    snp("82540em", |c, e| {
        discrete(c, e, MacFamily::Discrete82540Em, true)
    }),
    snp("82540em-eerd", |c, e| {
        discrete(c, e, MacFamily::Discrete82540Em, false)
    }),
    snp("82573l-eerd", |c, e| {
        discrete(c, e, MacFamily::Discrete82573L, false)
    }),
    snp("82574l", |c, e| {
        discrete(c, e, MacFamily::Discrete82574L, true)
    }),
    snp("82574l-eerd", |c, e| {
        discrete(c, e, MacFamily::Discrete82574L, false)
    }),
    negative("82540em-no-link", &[NO_LINK], |c, e| {
        rejected(
            c,
            e,
            IntelGbEConfig::new(MacFamily::Discrete82540Em).with_link(LinkMode::Down),
        )
    }),
    negative("82574l-no-link", &[NO_LINK], |c, e| {
        rejected(
            c,
            e,
            IntelGbEConfig::new(MacFamily::Discrete82574L).with_link(LinkMode::Down),
        )
    }),
    negative("pch2-swflag-busy", &[INIT_ERROR], |c, e| {
        rejected(
            c,
            e,
            IntelGbEConfig::new(MacFamily::Pch2).with_swflag_held_by_fw(true),
        )
    }),
    pxe("82540em-pxe", |c, a| {
        gbe_pxe(c, a, MacFamily::Discrete82540Em)
    }),
    pxe("82574l-pxe", |c, a| {
        gbe_pxe(c, a, MacFamily::Discrete82574L)
    }),
    pxe("diskless-dhcp-tftp", |c, a| gbe_pxe(c, a, MacFamily::Pch2)),
    Profile {
        name: "spt-retained-tx",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: |clock, esp| build_retained(clock, esp, RetainedRing::Tx),
    },
    Profile {
        name: "spt-retained-rx",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: |clock, esp| build_retained(clock, esp, RetainedRing::Rx),
    },
    Profile {
        name: "ich9-bm-phy-wake",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_ich9_bm,
    },
    Profile {
        name: "discrete-82573l",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82573l,
    },
    Profile {
        name: "ich8-82566mm",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82566mm,
    },
    Profile {
        name: "ich9-82567lm",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82567lm,
    },
    Profile {
        name: "ich9-82567lm-flash-bank1",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82567lm_flash_bank1,
    },
    Profile {
        name: "pch-82577lm",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82577lm,
    },
    Profile {
        name: "pch2-82579lm",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82579lm,
    },
    Profile {
        name: "pch2-82579lm-100m",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82579lm_100m,
    },
    Profile {
        name: "pch2-82579lm-10m",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82579lm_10m,
    },
    Profile {
        name: "pch2-82579lm-amt-block",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_82579lm_amt_block,
    },
    Profile {
        name: "lpt-i217lm",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_i217lm,
    },
    Profile {
        name: "spt-i219lm-ulp-flash-bank1",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_i219lm_ulp,
    },
    Profile {
        name: "spt-i219v-me-ulp",
        milestone: NET_MILESTONE,
        expect: NET_EXPECT,
        needs_esp: true,
        build: build_i219v_me_ulp,
    },
];
