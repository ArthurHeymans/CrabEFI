//! xHCI controller init and port power.

use super::speed::{LinkSpeed, Usb3Protocol};
use super::{IdentityMapper, TrbRing, XHCI_MMIO_SIZE, XhciError};
use crate::barrier;
use crate::dma;
use crate::drivers::mmio::MmioRegion;
use crate::drivers::pci::{self, PciDevice};
use crate::exec;
use crate::time::Timeout;
use tock_registers::{LocalRegisterCopy, register_bitfields};
use xhci::extended_capabilities::usb_legacy_support_capability::UsbLegacySupport;
use xhci::registers::capability::CapabilityParameters1;
use xhci::registers::operational::PortStatusAndControlRegister;
use xhci::registers::{Access64, Doorbell, Registers};

register_bitfields![u32,
    /// The first dword of an extended capability (xHCI 1.2, 7).
    CAPABILITY [
        ID OFFSET(0) NUMBITS(8) [
            LegacySupport = 1,
            SupportedProtocol = 2,
        ],
        /// In dwords from this capability, 0 for the last one.
        NEXT OFFSET(8) NUMBITS(8) [],
        MINOR_REVISION OFFSET(16) NUMBITS(8) [],
        MAJOR_REVISION OFFSET(24) NUMBITS(8) [],
    ],
    /// The third dword of a Supported Protocol capability.
    PROTOCOL_PORTS [
        FIRST OFFSET(0) NUMBITS(8) [],
        COUNT OFFSET(8) NUMBITS(8) [],
        SPEED_ID_COUNT OFFSET(28) NUMBITS(4) [],
    ],
];

register_bitfields![u16,
    HCIVERSION [
        MINOR OFFSET(0) NUMBITS(4) [],
        MAJOR_MINOR OFFSET(4) NUMBITS(4) [],
        MAJOR OFFSET(8) NUMBITS(8) [],
    ],
];

/// PAGESIZE is a bitmap: bit n advertises 2^(12+n) bytes, not a count.
fn scratchpad_page_size(mask: u16) -> Option<u32> {
    (mask != 0).then(|| 4096u32 << mask.trailing_zeros())
}

/// Align an interior page in an overallocated, 4 KiB-aligned allocation.
fn scratchpad_address(base: u64, page_size: u32) -> u64 {
    let mask = u64::from(page_size) - 1;
    (base + mask) & !mask
}

const INTEL_VID: u16 = 0x8086;
const SONY_VID: u16 = 0x104d;
const SONY_VAIO_T_SUBSYS_DID: u16 = 0x90a8;
const PCI_SUBSYSTEM_VENDOR_ID: u16 = 0x2c;
const USB_INTEL_XUSB2PR: u16 = 0xd0;
const USB_INTEL_USB2PRM: u16 = 0xd4;
const USB_INTEL_USB3_PSSEN: u16 = 0xd8;
const USB_INTEL_USB3PRM: u16 = 0xdc;

fn intel_port_switch_applies(
    vendor_id: u16,
    subsys_vid: Option<u16>,
    subsys_did: Option<u16>,
    devices: impl IntoIterator<Item = (u16, u8, u8, u8)>,
) -> bool {
    if vendor_id != INTEL_VID {
        return false;
    }
    if subsys_vid == Some(SONY_VID) && subsys_did == Some(SONY_VAIO_T_SUBSYS_DID) {
        return false;
    }
    devices.into_iter().any(|(vid, class, subclass, prog_if)| {
        vid == INTEL_VID && class == 0x0c && subclass == 0x03 && prog_if == 0x20
    })
}

impl super::XhciController {
    /// Walk the extended capabilities, take the controller from the BIOS, and
    /// return the USB 3 protocols.
    ///
    /// The controller gives the offset of each capability and the number of
    /// speed IDs. The walk stops at the first one outside the MMIO region.
    fn read_extended_capabilities(
        mmio: &MmioRegion,
        hccparams1: CapabilityParameters1,
    ) -> alloc::vec::Vec<Usb3Protocol> {
        let mut protocols = alloc::vec::Vec::new();
        let mut offset = u64::from(hccparams1.xhci_extended_capabilities_pointer()) * 4;
        while offset != 0 {
            let Some(header) = Self::read_extended_capability(mmio, offset, &mut protocols) else {
                log::warn!("xHCI: extended capability at {offset:#x} is outside the MMIO region");
                break;
            };
            offset = match header.read(CAPABILITY::NEXT) {
                0 => 0,
                next => offset + u64::from(next) * 4,
            };
        }
        protocols
    }

    /// Handle one extended capability and return its header, or `None` if it
    /// does not fit the MMIO region.
    fn read_extended_capability(
        mmio: &MmioRegion,
        offset: u64,
        protocols: &mut alloc::vec::Vec<Usb3Protocol>,
    ) -> Option<LocalRegisterCopy<u32, CAPABILITY::Register>> {
        let dword = |offset| Some(mmio.try_subregion(offset, 4).ok()?.read32(0));

        let header = LocalRegisterCopy::<u32, CAPABILITY::Register>::new(dword(offset)?);
        match header.read_as_enum(CAPABILITY::ID) {
            Some(CAPABILITY::ID::Value::LegacySupport) => {
                let registers = mmio.try_subregion(offset, 8).ok()?;
                // SAFETY: both registers are in the MMIO region of this
                // controller, and nothing else accesses them.
                Self::take_bios_ownership(unsafe {
                    UsbLegacySupport::new(usize::try_from(registers.base()).ok()?, IdentityMapper)
                });
            }
            Some(CAPABILITY::ID::Value::SupportedProtocol)
                if header.read(CAPABILITY::MAJOR_REVISION) == 3 =>
            {
                let ports =
                    LocalRegisterCopy::<u32, PROTOCOL_PORTS::Register>::new(dword(offset + 8)?);
                let speed_ids = usize::try_from(ports.read(PROTOCOL_PORTS::SPEED_ID_COUNT)).ok()?;
                let registers = mmio.try_subregion(offset, 16 + speed_ids * 4).ok()?;
                if let Some(first_port) = ports.read(PROTOCOL_PORTS::FIRST).checked_sub(1) {
                    let mut protocol = Usb3Protocol::new(
                        u8::try_from(first_port).ok()?,
                        u8::try_from(ports.read(PROTOCOL_PORTS::COUNT)).ok()?,
                        u8::try_from(header.read(CAPABILITY::MINOR_REVISION)).ok()?,
                    );
                    for index in 0..speed_ids {
                        protocol.add_speed_id(registers.read32(16 + index as u64 * 4));
                    }
                    protocols.push(protocol);
                }
            }
            _ => {}
        }
        Some(header)
    }

    pub(super) fn is_superspeed_port(&self, port: u8, speed: u8) -> bool {
        self.usb3_protocols
            .iter()
            .any(|protocol| protocol.contains(port))
            || speed >= 4
    }

    pub(super) fn usb3_speed_id(&self, root_port: u8, link: LinkSpeed) -> Option<u8> {
        self.usb3_protocols
            .iter()
            .find(|protocol| protocol.contains(root_port))
            .map_or_else(
                || Usb3Protocol::new(root_port, 1, 0).speed_id(link),
                |protocol| protocol.speed_id(link),
            )
    }

    /// Take ownership of the controller from BIOS/SMM
    ///
    /// xHCI has an optional extended capability for BIOS ownership handoff.
    /// Unlike EHCI, xHCI extended capabilities are memory-mapped, not in PCI config space.
    fn take_bios_ownership(mut legacy: UsbLegacySupport<IdentityMapper>) {
        if legacy.usblegsup.read_volatile().hc_bios_owned_semaphore() {
            log::debug!("xHCI: Taking ownership from BIOS");
            legacy.usblegsup.update_volatile(|register| {
                register.set_hc_os_owned_semaphore();
            });

            let timeout = Timeout::from_ms(1000);
            while !timeout.is_expired() {
                if !legacy.usblegsup.read_volatile().hc_bios_owned_semaphore() {
                    log::debug!("xHCI: BIOS released ownership");
                    break;
                }
                crate::time::delay_ms(10);
            }
        }

        legacy.usblegctlsts.update_volatile(|register| {
            register
                .clear_usb_smi_enable()
                .clear_smi_on_host_system_error_enable()
                .clear_smi_on_os_ownership_enable()
                .clear_smi_on_pci_command_enable()
                .clear_smi_on_bar_enable()
                .clear_smi_on_os_ownership_change()
                .clear_smi_on_pci_command()
                .clear_smi_on_bar();
        });
    }

    /// Switch shared USB 2.0 / SuperSpeed ports from Intel EHCI companions to xHCI.
    ///
    /// Intel 7/8/9-series PCHs (Panther Point, Lynx Point, Wildcat Point) share
    /// ports between EHCI and xHCI via PCI config registers 0xD0..0xDF on the
    /// xHCI function. Mirrors Linux's `usb_enable_intel_xhci_ports()`.
    ///
    /// Must run before the first `.await` in `new()` so xHCI switches shared
    /// ports before concurrent EHCI init is first polled.
    fn enable_intel_xhci_ports(pci_dev: &PciDevice) -> bool {
        let (subsys_vid, subsys_did) =
            match pci::try_read_config_u32(pci_dev.address, PCI_SUBSYSTEM_VENDOR_ID) {
                Ok(subsys) => (Some((subsys & 0xffff) as u16), Some((subsys >> 16) as u16)),
                Err(_) => (None, None),
            };
        let applies = pci::with_devices(|devices| {
            intel_port_switch_applies(
                pci_dev.vendor_id,
                subsys_vid,
                subsys_did,
                devices
                    .iter()
                    .map(|dev| (dev.vendor_id, dev.class_code, dev.subclass, dev.prog_if)),
            )
        });
        if !applies {
            return false;
        }

        // Enable SuperSpeed terminations before switching USB 2.0 wires so
        // USB 3.0 devices connect at SuperSpeed rather than falling back to USB 2.0.
        if let Ok(usb3_mask) = pci::try_read_config_u32(pci_dev.address, USB_INTEL_USB3PRM)
            && usb3_mask != 0xffff_ffff
        {
            let _ = pci::try_write_config_u32(pci_dev.address, USB_INTEL_USB3_PSSEN, usb3_mask);
            let actual =
                pci::try_read_config_u32(pci_dev.address, USB_INTEL_USB3_PSSEN).unwrap_or(0);
            log::debug!("xHCI: Intel USB3_PSSEN={actual:#x} (mask={usb3_mask:#x})");
        }
        if let Ok(usb2_mask) = pci::try_read_config_u32(pci_dev.address, USB_INTEL_USB2PRM)
            && usb2_mask != 0xffff_ffff
        {
            let _ = pci::try_write_config_u32(pci_dev.address, USB_INTEL_XUSB2PR, usb2_mask);
            let actual = pci::try_read_config_u32(pci_dev.address, USB_INTEL_XUSB2PR).unwrap_or(0);
            log::debug!("xHCI: Intel XUSB2PR={actual:#x} (mask={usb2_mask:#x})");
        }
        true
    }

    /// Route shared Intel ports back to EHCI if xHCI initialization fails.
    fn disable_intel_xhci_ports(pci_addr: pci::PciAddress) {
        let _ = pci::try_write_config_u32(pci_addr, USB_INTEL_USB3_PSSEN, 0);
        let _ = pci::try_write_config_u32(pci_addr, USB_INTEL_XUSB2PR, 0);
    }

    /// Create a new xHCI controller from a PCI device
    pub async fn new(pci_dev: &PciDevice) -> Result<Self, XhciError> {
        let mmio_base = pci_dev.mmio_base().ok_or(XhciError::NotReady)?;
        // SAFETY: mmio_base is a PCI BAR address for this xHCI controller,
        // mapped by the platform and valid for the device's lifetime.
        let mmio = unsafe {
            MmioRegion::try_new(mmio_base, XHCI_MMIO_SIZE).map_err(|e| {
                log::error!("xHCI MMIO region invalid at {mmio_base:#x}: {e}");
                XhciError::InvalidParameter
            })?
        };

        let mmio_address = usize::try_from(mmio_base).map_err(|_| XhciError::InvalidParameter)?;

        // Enable the device (bus master + memory space)
        pci::enable_device(pci_dev);

        let registers = unsafe {
            Registers::new_with_64bit_access(mmio_address, IdentityMapper, Access64::LowHigh)
        };
        let hciversion = registers.capability.hciversion.read_volatile().get();
        let version = LocalRegisterCopy::<u16, HCIVERSION::Register>::new(hciversion);
        let hccparams1 = registers.capability.hccparams1.read_volatile();
        let hcsparams1 = registers.capability.hcsparams1.read_volatile();
        let hcsparams2 = registers.capability.hcsparams2.read_volatile();

        let context_size = if hccparams1.context_size() { 64 } else { 32 };
        let num_scratchpad_bufs = u16::try_from(hcsparams2.max_scratchpad_buffers())
            .expect("xHCI scratchpad count is a 10-bit field");
        let usb3_protocols = Self::read_extended_capabilities(&mmio, hccparams1);
        let switched_intel_ports = Self::enable_intel_xhci_ports(pci_dev);

        let result = async {
            let num_ports = hcsparams1.number_of_ports();
            let max_slots = hcsparams1.number_of_device_slots() as usize;

            log::info!(
                "xHCI version: {}.{}.{}, ports: {}, slots: {}",
                version.read(HCIVERSION::MAJOR),
                version.read(HCIVERSION::MAJOR_MINOR),
                version.read(HCIVERSION::MINOR),
                num_ports,
                max_slots,
            );

            let page_size =
                scratchpad_page_size(registers.operational.pagesize.read_volatile().get())
                    .ok_or(XhciError::NotReady)?;

            log::debug!(
                "xHCI: context_size={}, scratchpad_bufs={}",
                context_size,
                num_scratchpad_bufs
            );

            // Slot IDs are one-based; include the highest advertised slot.
            let mut slots = alloc::vec::Vec::new();
            slots
                .try_reserve_exact(max_slots + 1)
                .map_err(|_| XhciError::AllocationFailed)?;
            slots.resize_with(max_slots + 1, || None);
            let mut pending_parents = alloc::vec::Vec::new();
            pending_parents
                .try_reserve_exact(max_slots + 1)
                .map_err(|_| XhciError::AllocationFailed)?;
            pending_parents.resize(max_slots + 1, None);

            let mut controller = Self {
                pci_address: pci_dev.address,
                mmio,
                registers,
                hci_version: hciversion,
                num_ports,
                usb3_protocols,
                page_size,
                context_size,
                dcbaa: None,
                scratchpad_array: None,
                scratchpad_bufs: alloc::vec::Vec::new(),
                num_scratchpad_bufs,
                cmd_ring: TrbRing::empty(), // Will be initialized in init()
                erst: None,
                event_ring: TrbRing::empty(), // Will be initialized in init()
                control_buffer: None,
                slots,
                pending_parents,
                interrupt_polls: alloc::vec::Vec::new(),
            };

            controller.init().await?;

            // Give USB devices time to connect and be detected
            exec::sleep_ms(50).await;

            Ok(controller)
        }
        .await;

        if result.is_err() && switched_intel_ports {
            Self::disable_intel_xhci_ports(pci_dev.address);
        }
        result
    }

    #[inline]
    pub(super) fn portsc(&self, port: u8) -> PortStatusAndControlRegister {
        self.registers
            .port_register_set
            .port(port as usize)
            .portsc
            .read_volatile()
    }

    pub(super) fn prepare_portsc_write(register: &mut PortStatusAndControlRegister) {
        register
            .set_0_port_enabled_disabled()
            .set_0_port_reset()
            .clear_port_link_state_write_strobe()
            .set_0_connect_status_change()
            .set_0_port_enabled_disabled_change()
            .set_0_warm_port_reset_change()
            .set_0_over_current_change()
            .set_0_port_reset_change()
            .set_0_port_link_state_change()
            .set_0_port_config_error_change()
            .set_0_warm_port_reset();
    }

    pub(super) fn update_portsc<F>(&mut self, port: u8, update: F)
    where
        F: FnOnce(&mut PortStatusAndControlRegister),
    {
        self.registers
            .port_register_set
            .port_mut(port as usize)
            .portsc
            .update_volatile(|register| {
                Self::prepare_portsc_write(register);
                update(register);
            });
    }

    pub(super) fn clear_port_changes(&mut self, port: u8) {
        self.update_portsc(port, |register| {
            register
                .clear_connect_status_change()
                .clear_port_enabled_disabled_change()
                .clear_warm_port_reset_change()
                .clear_over_current_change()
                .clear_port_reset_change()
                .clear_port_link_state_change()
                .clear_port_config_error_change();
        });
    }

    /// Ring a doorbell
    ///
    /// IMPORTANT: Caller must ensure memory barrier (fence) is executed
    /// before calling this to ensure all TRBs are visible to hardware.
    ///
    /// After writing the doorbell, a readback is performed to flush the PCI
    /// posted write buffer. Without this, the write may sit in a PCIe buffer
    /// and not reach the controller immediately (causing timeouts on some HW).
    /// This follows the Linux kernel's pattern in xhci-ring.c.
    #[inline]
    pub(super) fn ring_doorbell(&mut self, slot: u8, target: u8) {
        let mut doorbell = Doorbell::default();
        doorbell.set_doorbell_target(target);
        self.registers
            .doorbell
            .write_volatile_at(slot as usize, doorbell);
        let _ = self.registers.doorbell.read_volatile_at(slot as usize);
    }

    /// Initialize the controller
    pub(super) async fn init(&mut self) -> Result<(), XhciError> {
        if !exec::wait_for(100, || {
            !self
                .registers
                .operational
                .usbsts
                .read_volatile()
                .controller_not_ready()
        })
        .await
        {
            log::error!("xHCI: controller not ready (CNR still set)");
            return Err(XhciError::Timeout);
        }

        self.registers
            .operational
            .usbcmd
            .update_volatile(|command| {
                command.clear_run_stop();
            });
        if !exec::wait_for(100, || {
            self.registers
                .operational
                .usbsts
                .read_volatile()
                .hc_halted()
        })
        .await
        {
            log::error!("xHCI: controller did not halt");
            return Err(XhciError::Timeout);
        }

        self.registers
            .operational
            .usbcmd
            .update_volatile(|command| {
                command.set_host_controller_reset();
            });
        exec::sleep_ms(1).await;
        if !exec::wait_for(500, || {
            !self
                .registers
                .operational
                .usbcmd
                .read_volatile()
                .host_controller_reset()
                && !self
                    .registers
                    .operational
                    .usbsts
                    .read_volatile()
                    .controller_not_ready()
        })
        .await
        {
            log::error!("xHCI: host controller reset did not complete");
            return Err(XhciError::Timeout);
        }

        self.registers
            .operational
            .usbcmd
            .update_volatile(|command| {
                command.clear_interrupter_enable();
            });
        // Enable only the slots we can actually track: slot IDs are 1-based
        // and index directly into `slots`, so the highest usable ID is
        // `len() - 1` (index 0 is never assigned). Programming more would let
        // the controller hand out IDs with no table entry.
        self.registers.operational.config.update_volatile(|config| {
            config.set_max_device_slots_enabled(
                u8::try_from(self.slots.len().saturating_sub(1))
                    .expect("slot table is sized from the 8-bit MaxSlots field"),
            );
        });

        // Allocate and set up DCBAA (Device Context Base Address Array)
        // DCBAA[0] is reserved for scratchpad buffer array pointer
        // DCBAA[1..max_slots] are for device context pointers
        // One DCBAA entry per slot ID, entry 0 being the scratchpad array.
        let dcbaa_bytes = (self.slots.len() * 8).max(4096);
        let dcbaa = self.alloc_control_dma(dcbaa_bytes)?;
        let dcbaa_dma = dcbaa.dma_address();

        // Allocate scratchpad buffers if needed
        // This is CRITICAL - many controllers (especially Intel) will fail with HSE
        // (Host System Error) if scratchpad buffers aren't allocated when required.
        if self.num_scratchpad_bufs > 0 {
            log::debug!(
                "xHCI: Allocating {} scratchpad buffers (page_size={})",
                self.num_scratchpad_bufs,
                self.page_size
            );

            // Allocate the scratchpad buffer array (array of u64 pointers)
            let sp_array_bytes = (usize::from(self.num_scratchpad_bufs) * 8).max(4096);
            let sp_array = self.alloc_control_dma(sp_array_bytes)?;
            let sp_array_dma = sp_array.dma_address();

            // Allocate the actual scratchpad buffers (page-aligned, page-sized)
            // Each buffer must be page-aligned according to the controller's page size
            let page_size = self.page_size;
            for i in 0..self.num_scratchpad_bufs as usize {
                // EFI only guarantees 4 KiB CPU alignment, and a translated DMA
                // domain can shift the device-side alignment. Reserve enough
                // padding to fit a controller-page-aligned interior buffer for
                // any translated DMA address.
                let buf_bytes = (page_size as usize)
                    .checked_mul(2)
                    .and_then(|n| n.checked_sub(1))
                    .ok_or(XhciError::AllocationFailed)?;
                let buf = self.alloc_control_dma(buf_bytes)?;
                let buf_dma_addr = scratchpad_address(buf.dma_address(), page_size);
                let Some(buf_dma_end) = buf_dma_addr.checked_add(u64::from(page_size)) else {
                    // SAFETY: allocation was never published to hardware.
                    unsafe { buf.free_confirmed() };
                    return Err(XhciError::AllocationFailed);
                };
                let Some(alloc_dma_end) = buf.dma_address().checked_add(buf.len() as u64) else {
                    // SAFETY: allocation was never published to hardware.
                    unsafe { buf.free_confirmed() };
                    return Err(XhciError::AllocationFailed);
                };
                if buf_dma_addr < buf.dma_address() || buf_dma_end > alloc_dma_end {
                    // SAFETY: allocation was never published to hardware.
                    unsafe { buf.free_confirmed() };
                    return Err(XhciError::AllocationFailed);
                }
                buf.sync_for_device(dma::DmaDirection::Bidirectional)?;
                self.scratchpad_bufs.push(buf);

                // Store device-visible pointer in scratchpad array
                sp_array.cells::<u64>()[i].set(buf_dma_addr);
            }
            sp_array.sync_for_device(dma::DmaDirection::ToDevice)?;
            self.scratchpad_array = Some(sp_array);

            // Store scratchpad array DMA pointer in DCBAA[0]
            dcbaa.cells::<u64>()[0].set(sp_array_dma);

            log::debug!(
                "xHCI: Scratchpad array at {:#x}, stored in DCBAA[0]",
                sp_array_dma
            );
        }

        dcbaa.sync_for_device(dma::DmaDirection::ToDevice)?;
        self.dcbaa = Some(dcbaa);

        // Publish DCBAA and scratchpads before programming DCBAAP.
        barrier::mmio_write();

        let mut dcbaap =
            xhci::registers::operational::DeviceContextBaseAddressArrayPointerRegister::default();
        dcbaap.set(dcbaa_dma);
        self.registers.operational.dcbaap.write_volatile(dcbaap);

        // Allocate command ring (256 TRBs)
        let cmd_ring_dma = self.alloc_control_dma(4096)?;
        self.cmd_ring = TrbRing::new(cmd_ring_dma, 256)?;

        // Publish initialized command ring before programming CRCR.
        barrier::mmio_write();

        // Set command ring pointer
        self.registers.operational.crcr.update_volatile(|crcr| {
            crcr.set_0_command_stop().set_0_command_abort();
            crcr.set_command_ring_pointer(self.cmd_ring.dma_base);
            if self.cmd_ring.cycle {
                crcr.set_ring_cycle_state();
            } else {
                crcr.clear_ring_cycle_state();
            }
        });

        // Allocate event ring (256 TRBs) - no link TRB for event rings
        let event_ring_alloc = self.alloc_control_dma(4096)?;
        self.event_ring = TrbRing::new_event_ring(event_ring_alloc, 256)?;
        let event_ring_dma = self.event_ring.dma_base;

        // Allocate Event Ring Segment Table (ERST)
        let erst = self.alloc_control_dma(4096)?;
        let erst_dma = erst.dma_address();

        // Set up ERST entry (xHCI spec 6.5)
        // Structure: u64 base address, u32 size, u32 reserved
        erst.cells::<u64>()[0].set(event_ring_dma); // Ring Segment Base Address (64-bit)
        erst.cells::<u32>()[2].set(256); // Ring Segment Size (32-bit, number of TRBs)
        erst.sync_for_device(dma::DmaDirection::ToDevice)?;
        self.erst = Some(erst);

        // Publish event ring and ERST before programming interrupter registers.
        barrier::mmio_write();

        {
            let mut interrupter = self.registers.interrupter_register_set.interrupter_mut(0);
            interrupter.erstsz.update_volatile(|erstsz| {
                erstsz.set(1);
            });
            interrupter.erdp.update_volatile(|erdp| {
                erdp.set_event_ring_dequeue_pointer(event_ring_dma);
                erdp.clear_event_handler_busy();
            });
            interrupter.erstba.update_volatile(|erstba| {
                erstba.set(erst_dma);
            });
            interrupter.iman.update_volatile(|iman| {
                iman.set_0_interrupt_pending().set_interrupt_enable();
            });
        }

        // Order all ring/table MMIO setup before starting the controller.
        barrier::mmio_write();

        self.registers
            .operational
            .usbcmd
            .update_volatile(|command| {
                command.set_run_stop().set_interrupter_enable();
            });
        if !exec::wait_for(100, || {
            !self
                .registers
                .operational
                .usbsts
                .read_volatile()
                .hc_halted()
        })
        .await
        {
            log::error!("xHCI: host controller failed to start");
            self.registers
                .operational
                .usbcmd
                .update_volatile(|command| {
                    command.clear_run_stop();
                });
            // Controller-visible allocations remain retained even if stopping
            // also fails; a delayed start must never access freed memory.
            return Err(XhciError::Timeout);
        }

        // Power on all ports - many real hardware controllers require explicit port power
        self.power_on_ports().await;

        log::info!("xHCI controller initialized");
        Ok(())
    }

    /// Power on all ports
    ///
    /// Many xHCI controllers (especially on real hardware) require explicit
    /// port power enable. Without this, devices won't be detected.
    pub(super) async fn power_on_ports(&mut self) {
        for port in 0..self.num_ports {
            if self.portsc(port).port_power() {
                continue;
            }
            self.update_portsc(port, |portsc| {
                portsc.set_port_power();
            });
            log::debug!("xHCI: Powered on port {}", port);
        }
        exec::sleep_ms(20).await;
    }
}

#[cfg(test)]
mod tests {
    use super::{INTEL_VID, SONY_VAIO_T_SUBSYS_DID, SONY_VID, intel_port_switch_applies};

    #[test]
    fn intel_port_switch_checks_vendor_quirk_and_ehci_companion() {
        let intel_ehci = [(INTEL_VID, 0x0c, 0x03, 0x20)];
        let other_ehci = [(0x1022, 0x0c, 0x03, 0x20)];
        let intel_xhci = [(INTEL_VID, 0x0c, 0x03, 0x30)];

        assert!(!intel_port_switch_applies(0x1022, None, None, intel_ehci));
        assert!(!intel_port_switch_applies(
            INTEL_VID,
            Some(SONY_VID),
            Some(SONY_VAIO_T_SUBSYS_DID),
            intel_ehci
        ));
        assert!(!intel_port_switch_applies(INTEL_VID, None, None, []));
        assert!(!intel_port_switch_applies(
            INTEL_VID, None, None, other_ehci
        ));
        assert!(!intel_port_switch_applies(
            INTEL_VID, None, None, intel_xhci
        ));
        assert!(intel_port_switch_applies(
            INTEL_VID,
            Some(0x1849),
            Some(0x8cb1),
            intel_ehci
        ));
    }
}
