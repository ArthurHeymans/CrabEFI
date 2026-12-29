use crate::arch::{flush_cache_range, invalidate_cache_range};
use crate::barrier;
use crate::dma::DmaCell;
use crate::drivers::pci::{self, PciAddress, PciDevice};
use crate::exec;
use crate::time::wait_for;
use core::ptr;
use tock_registers::interfaces::{ReadWriteable, Readable, Writeable};

use super::controller::{Direction, SetupPacket, UsbController, UsbDevice, UsbError, UsbSpeed};
use super::ohci_regs::{
    self, HCCOMMANDSTATUS, HCCONTROL, HCINTERRUPTSTATUS, HCREVISION, HCRHDESCRIPTORA,
    HCRHPORTSTATUS, HCRHSTATUS,
};
use super::port::{Control, PortController, RootCommand, RootKind, RootStatus};

tock_registers::register_bitfields![u32,
    OHCI_REVISION [
        MINOR OFFSET(0) NUMBITS(4) [],
        MAJOR OFFSET(4) NUMBITS(4) [],
    ],
    TD_CONTROL [CC OFFSET(28) NUMBITS(4) [NotAccessed = 15]],
];

/// Host Controller Communication Area (256 bytes, 256-byte aligned)
#[repr(C, align(256))]
#[derive(Clone, Copy)]
pub struct Hcca {
    pub interrupt_table: [u32; 32],
    pub frame_number: u16,
    pub pad1: u16,
    pub done_head: u32,
    pub reserved: [u8; 116],
}

impl Default for Hcca {
    fn default() -> Self {
        Self {
            interrupt_table: [0; 32],
            frame_number: 0,
            pad1: 0,
            done_head: 0,
            reserved: [0; 116],
        }
    }
}

/// Endpoint Descriptor (16 bytes, 16-byte aligned)
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct EndpointDescriptor {
    pub control: u32,
    pub tail_td: u32,
    pub head_td: u32,
    pub next_ed: u32,
}

impl EndpointDescriptor {
    pub const CTRL_FA_MASK: u32 = 0x7F; // Function address
    pub const CTRL_EN_SHIFT: u32 = 7; // Endpoint number
    pub const CTRL_EN_MASK: u32 = 0xF << 7;
    pub const CTRL_D_SHIFT: u32 = 11; // Direction
    pub const CTRL_D_OUT: u32 = 1 << 11;
    pub const CTRL_D_IN: u32 = 2 << 11;
    pub const CTRL_S: u32 = 1 << 13; // Speed (1 = low speed)
    pub const CTRL_K: u32 = 1 << 14; // Skip
    pub const CTRL_F: u32 = 1 << 15; // Format (1 = isochronous)
    pub const CTRL_MPS_SHIFT: u32 = 16; // Max packet size
    pub const CTRL_MPS_MASK: u32 = 0x7FF << 16;

    pub const HEAD_HALTED: u32 = 1 << 0;
    pub const HEAD_TOGGLE: u32 = 1 << 1;

    pub fn new(
        device_addr: u8,
        endpoint: u8,
        max_packet: u16,
        is_low_speed: bool,
        direction: Option<Direction>,
    ) -> Self {
        let mut control = (device_addr as u32) & Self::CTRL_FA_MASK;
        control |= ((endpoint as u32) << Self::CTRL_EN_SHIFT) & Self::CTRL_EN_MASK;
        control |= ((max_packet as u32) << Self::CTRL_MPS_SHIFT) & Self::CTRL_MPS_MASK;

        if is_low_speed {
            control |= Self::CTRL_S;
        }

        if let Some(dir) = direction {
            match dir {
                Direction::Out => control |= Self::CTRL_D_OUT,
                Direction::In => control |= Self::CTRL_D_IN,
                Direction::Setup => {} // From TD
            }
        }

        Self {
            control,
            tail_td: 0,
            head_td: 0,
            next_ed: 0,
        }
    }

    /// # Safety
    /// `addr` must identify a live, aligned ED with no CPU alias to these links.
    unsafe fn links_at<'a>(addr: u32) -> (&'a DmaCell<u32>, &'a DmaCell<u32>) {
        let ed = addr as *mut Self;
        // SAFETY: HeadP and TailP are distinct, aligned DMA words.
        unsafe {
            (
                DmaCell::from_ptr(&raw mut (*ed).head_td),
                DmaCell::from_ptr(&raw mut (*ed).tail_td),
            )
        }
    }
}

/// Transfer Descriptor (16 bytes, 16-byte aligned)
#[repr(C, align(16))]
#[derive(Clone, Copy, Default)]
pub struct TransferDescriptor {
    pub control: u32,
    pub cbp: u32,
    pub next_td: u32,
    pub be: u32,
}

impl TransferDescriptor {
    pub const CTRL_R: u32 = 1 << 18; // Buffer Rounding
    pub const CTRL_DP_SHIFT: u32 = 19; // Direction/PID
    pub const CTRL_DP_SETUP: u32 = 0 << 19;
    pub const CTRL_DP_OUT: u32 = 1 << 19;
    pub const CTRL_DP_IN: u32 = 2 << 19;
    pub const CTRL_DI_SHIFT: u32 = 21; // Delay Interrupt
    pub const CTRL_DI_NONE: u32 = 7 << 21;
    pub const CTRL_T_SHIFT: u32 = 24; // Data Toggle
    pub const CTRL_T_DATA0: u32 = 2 << 24;
    pub const CTRL_T_DATA1: u32 = 3 << 24;
    pub const CTRL_EC_SHIFT: u32 = 26; // Error Count
    pub const CTRL_CC_NOT_ACCESSED: u32 = TD_CONTROL::CC::NotAccessed.value;

    /// Condition codes
    pub const CC_NO_ERROR: u32 = 0;
    pub const CC_CRC: u32 = 1;
    pub const CC_BIT_STUFFING: u32 = 2;
    pub const CC_DATA_TOGGLE: u32 = 3;
    pub const CC_STALL: u32 = 4;
    pub const CC_DEVICE_NOT_RESPONDING: u32 = 5;
    pub const CC_PID_CHECK_FAILURE: u32 = 6;
    pub const CC_UNEXPECTED_PID: u32 = 7;
    pub const CC_DATA_OVERRUN: u32 = 8;
    pub const CC_DATA_UNDERRUN: u32 = 9;
    pub const CC_BUFFER_OVERRUN: u32 = 12;
    pub const CC_BUFFER_UNDERRUN: u32 = 13;
    pub const CC_NOT_ACCESSED: u32 = 14;

    /// Bytes the controller moved for a completed TD of `len` bytes at
    /// `buffer`, which is contiguous. `None` if the controller reports a
    /// position outside it.
    fn transferred(&self, buffer: u32, len: usize) -> Option<usize> {
        // SAFETY: `self.cbp` is valid and aligned for reads.
        let cbp = unsafe { DmaCell::load(&raw const self.cbp) };
        // The controller clears CBP once the buffer is used up. At the start
        // of the buffer it means that an empty packet came.
        if cbp == 0 {
            return Some(len);
        }
        let done = cbp.checked_sub(buffer)? as usize;
        (done < len).then_some(done)
    }

    pub fn setup(buffer: u32, next: u32) -> Self {
        Self {
            control: Self::CTRL_DP_SETUP | Self::CTRL_T_DATA0 | Self::CTRL_CC_NOT_ACCESSED,
            cbp: buffer,
            next_td: next,
            be: buffer + 7, // 8 bytes
        }
    }

    pub fn data(buffer: u32, length: usize, is_in: bool, toggle: bool, next: u32) -> Self {
        let mut control = if is_in {
            Self::CTRL_DP_IN
        } else {
            Self::CTRL_DP_OUT
        };
        control |= Self::CTRL_R; // Buffer rounding
        control |= if toggle {
            Self::CTRL_T_DATA1
        } else {
            Self::CTRL_T_DATA0
        };
        control |= Self::CTRL_CC_NOT_ACCESSED;

        Self {
            control,
            cbp: if length > 0 { buffer } else { 0 },
            next_td: next,
            be: if length > 0 {
                buffer + (length as u32 - 1)
            } else {
                0
            },
        }
    }

    pub fn status(is_in: bool, next: u32) -> Self {
        let mut control = if is_in {
            Self::CTRL_DP_IN
        } else {
            Self::CTRL_DP_OUT
        };
        control |= Self::CTRL_T_DATA1;
        control |= Self::CTRL_CC_NOT_ACCESSED;
        control |= 0 << Self::CTRL_DI_SHIFT; // Immediate interrupt

        Self {
            control,
            cbp: 0,
            next_td: next,
            be: 0,
        }
    }

    /// Get the DMA-updated condition code.
    pub fn condition_code(&self) -> u32 {
        // SAFETY: `self.control` is valid and aligned for reads.
        let control = unsafe { DmaCell::load(&raw const self.control) };
        TD_CONTROL::CC.read(control)
    }

    /// How a TD ended whose ED is done.
    ///
    /// The condition is "not accessed" if an earlier TD, or the ED itself,
    /// stopped the endpoint.
    fn result(&self) -> Result<(), UsbError> {
        match self.condition_code() {
            Self::CC_NO_ERROR => Ok(()),
            Self::CC_STALL => Err(UsbError::Stall),
            _ => Err(UsbError::TransactionError),
        }
    }

    /// The data toggle that comes next, for a TD that the controller did not
    /// finish. It keeps the toggle of the packets so far here, not in the ED.
    fn next_toggle(&self) -> bool {
        // SAFETY: `self.control` is valid and aligned for reads.
        let control = unsafe { DmaCell::load(&raw const self.control) };
        control & (1 << Self::CTRL_T_SHIFT) != 0
    }
}

const MAX_DEVICES: usize = 8;
const MAX_PORTS: usize = 8;

#[derive(Clone, Copy)]
enum List {
    Control,
    Bulk,
}

pub struct OhciController {
    pci_address: PciAddress,
    regs: *const ohci_regs::OhciRegs,
    /// Base address for port registers (first port at offset 0x54 from MMIO base)
    port_regs_base: u64,
    num_ports: u8,
    devices: [Option<UsbDevice>; MAX_DEVICES],
    next_address: u8,
    hcca: u32,
    control_ed: u32,
    bulk_ed: u32,
    dma_buffer: u32,
    /// Set when the controller stopped making frames. It may still hold
    /// descriptors, so they are not used again.
    dma_quarantined: bool,
}

impl OhciController {
    const DMA_BUFFER_SIZE: usize = 64 * 1024;

    /// Descriptors do not share a cache line, so that writing one back does not
    /// undo what the controller wrote to another.
    const DMA_SLOT_SIZE: u32 = 128;

    pub async fn new(pci_dev: &PciDevice) -> Result<Self, UsbError> {
        let mmio_base = pci_dev.mmio_base().ok_or(UsbError::NotReady)?;

        pci::enable_device(pci_dev);

        let regs = mmio_base as *const ohci_regs::OhciRegs;
        let port_regs_base = mmio_base + ohci_regs::HCRHPORTSTATUS_BASE;

        let regs_ref = unsafe { &*regs };
        let version = regs_ref.hcrevision.read(HCREVISION::REV);
        log::info!(
            "OHCI version: {}.{}",
            OHCI_REVISION::MAJOR.read(version),
            OHCI_REVISION::MINOR.read(version)
        );

        let num_ports = regs_ref.hcrhdescriptora.read(HCRHDESCRIPTORA::NDP) as u8;
        log::info!("OHCI: {} ports", num_ports);

        // HCCA requires 256-byte alignment.
        let hcca = super::allocate_dma32(1)?;
        let control_ed = super::allocate_dma32(1)?;
        let bulk_ed = super::allocate_dma32(1)?;

        let dma_pages = Self::DMA_BUFFER_SIZE.div_ceil(4096);
        let dma_buffer = super::allocate_dma32(dma_pages as u64)?;

        let mut controller = Self {
            pci_address: pci_dev.address,
            regs,
            port_regs_base,
            num_ports: num_ports.min(MAX_PORTS as u8),
            devices: core::array::from_fn(|_| None),
            next_address: 1,
            hcca,
            control_ed,
            bulk_ed,
            dma_buffer,
            dma_quarantined: false,
        };

        controller.init().await?;

        Ok(controller)
    }

    #[inline]
    fn regs(&self) -> &ohci_regs::OhciRegs {
        unsafe { &*self.regs }
    }

    #[inline]
    fn port(&self, port: u8) -> &ohci_regs::OhciPortRegs {
        unsafe { &*((self.port_regs_base + port as u64 * 4) as *const ohci_regs::OhciPortRegs) }
    }

    /// The one ED in the DMA buffer. Control and bulk transfers share it and the
    /// TDs, as each takes its ED off the list before it returns.
    fn ed_addr(&self) -> u32 {
        self.dma_buffer
    }

    fn td_addr(&self, slot: u32) -> u32 {
        self.dma_buffer + (1 + slot) * Self::DMA_SLOT_SIZE
    }

    fn setup_addr(&self) -> u32 {
        self.td_addr(4)
    }

    /// A page for the data of one TD.
    fn data_addr(&self) -> u32 {
        self.dma_buffer + 4096
    }

    /// Point the dummy ED at the head of a list to `ed_addr`, or to nothing if 0.
    fn set_first_ed(&mut self, list: List, ed_addr: u32) {
        let head = match list {
            List::Control => self.control_ed,
            List::Bulk => self.bulk_ed,
        };
        let head_ed = head as *mut EndpointDescriptor;
        // SAFETY: `init` set up the dummy ED, and the cell is used only here.
        unsafe { DmaCell::from_ptr(&raw mut (*head_ed).next_ed) }.set(ed_addr);
        flush_cache_range(u64::from(head), size_of::<EndpointDescriptor>());
        barrier::mmio_write();
    }

    /// Take the ED off its list again.
    ///
    /// The controller may hold an ED, also one without work, until a frame
    /// starts with the list disabled. Its current ED register keeps its value,
    /// so software clears it (OHCI 1.0a, 5.2.7.1.2).
    fn unlink_ed(&mut self, list: List) -> Result<(), UsbError> {
        self.regs().hccontrol.modify(match list {
            List::Control => HCCONTROL::CLE::CLEAR,
            List::Bulk => HCCONTROL::BLE::CLEAR,
        });
        // The read makes sure that the controller has the write.
        barrier::mmio_general();
        self.regs().hccontrol.get();
        self.regs()
            .hcinterruptstatus
            .write(HCINTERRUPTSTATUS::SF::SET);
        if !wait_for(100, || {
            self.regs().hcinterruptstatus.is_set(HCINTERRUPTSTATUS::SF)
        }) {
            log::error!("OHCI: frames stopped; the controller is not used any more");
            if !self.reset_controller() {
                log::error!("OHCI: controller reset failed");
            }
            self.dma_quarantined = true;
            return Err(UsbError::Timeout);
        }

        self.set_first_ed(list, 0);
        match list {
            List::Control => self.regs().hccontrolcurrented.set(0),
            List::Bulk => self.regs().hcbulkcurrented.set(0),
        }
        self.regs().hccontrol.modify(match list {
            List::Control => HCCONTROL::CLE::SET,
            List::Bulk => HCCONTROL::BLE::SET,
        });
        Ok(())
    }

    /// Wait until the controller is done with the TDs of an ED.
    fn wait_for_ed(ed_addr: u32, head: &DmaCell<u32>, tail: u32) -> bool {
        wait_for(5000, || {
            invalidate_cache_range(u64::from(ed_addr), size_of::<EndpointDescriptor>());
            barrier::dma_read();
            let head = head.get();
            head & EndpointDescriptor::HEAD_HALTED != 0 || head & !0xf == tail
        })
    }

    async fn init(&mut self) -> Result<(), UsbError> {
        let fminterval = self.regs().hcfminterval.get();
        let fminterval_toggle = fminterval & (1 << 31);

        if self.regs().hccontrol.is_set(HCCONTROL::IR) {
            self.regs().hccommandstatus.write(HCCOMMANDSTATUS::OCR::SET);
            exec::wait_for(500, || !self.regs().hccontrol.is_set(HCCONTROL::IR)).await;
        }

        let current_state = self.regs().hccontrol.read(HCCONTROL::HCFS);

        if current_state != 0 {
            self.regs().hccontrol.write(HCCONTROL::HCFS::Reset);
            exec::sleep_ms(50).await;
        }

        self.regs().hccommandstatus.write(HCCOMMANDSTATUS::HCR::SET);

        if !wait_for(100, || {
            !self.regs().hccommandstatus.is_set(HCCOMMANDSTATUS::HCR)
        }) {
            return Err(UsbError::Timeout);
        }

        // Now in USB Suspend state, we have 2ms to complete setup

        let control_ed = unsafe { &mut *(self.control_ed as *mut EndpointDescriptor) };
        control_ed.control = EndpointDescriptor::CTRL_K;
        control_ed.next_ed = 0;

        let bulk_ed = unsafe { &mut *(self.bulk_ed as *mut EndpointDescriptor) };
        bulk_ed.control = EndpointDescriptor::CTRL_K;
        bulk_ed.next_ed = 0;

        // Publish HCCA and dummy EDs before programming controller registers
        // and transitioning to Operational.
        flush_cache_range(u64::from(self.hcca), 256);
        flush_cache_range(u64::from(self.control_ed), 32);
        flush_cache_range(u64::from(self.bulk_ed), 32);
        barrier::mmio_write();

        self.regs().hchcca.set(self.hcca);
        self.regs().hccontrolheaded.set(self.control_ed);
        self.regs().hcbulkheaded.set(self.bulk_ed);

        // FSLargestDataPacket = ((FrameInterval - 210) * 6 / 7) per OHCI spec
        let frame_interval = fminterval & 0x3FFF;
        let fslpd = ((frame_interval.saturating_sub(210)) * 6) / 7;
        let new_fminterval = frame_interval | (fslpd << 16) | (!fminterval_toggle & (1 << 31));
        self.regs().hcfminterval.set(new_fminterval);

        // Periodic start = 90% of frame interval.
        let periodic_start = ((fminterval & 0x3FFF) * 9) / 10;
        self.regs().hcperiodicstart.set(periodic_start);

        self.regs().hcinterruptstatus.set(0xFFFFFFFF);

        self.regs()
            .hccontrol
            .write(HCCONTROL::CLE::SET + HCCONTROL::BLE::SET + HCCONTROL::HCFS::Operational);

        // Power on all ports (LPSC).
        self.regs().hcrhstatus.write(HCRHSTATUS::LPSC::SET);

        exec::sleep_ms(100).await; // Wait for power to stabilize

        log::info!("OHCI controller initialized");
        Ok(())
    }

    fn control_transfer_internal(
        &mut self,
        device: super::controller::TransferTarget,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        if self.dma_quarantined {
            return Err(UsbError::NotReady);
        }
        let is_in = (request_type & 0x80) != 0;
        let data_len = data.as_ref().map(|h| h.len()).unwrap_or(0);
        if data_len > 4096 || data_len > u16::MAX as usize {
            return Err(UsbError::InvalidParameter);
        }

        let setup_addr = self.setup_addr();
        let setup_packet = SetupPacket::new(request_type, request, value, index, data_len as u16);
        unsafe {
            ptr::copy_nonoverlapping(setup_packet.as_bytes().as_ptr(), setup_addr as *mut u8, 8);
        }

        let ed_addr = self.ed_addr();
        let data_buffer = self.data_addr();

        if let Some(ref d) = data
            && !is_in
        {
            unsafe {
                ptr::copy_nonoverlapping(d.as_ptr(), data_buffer as *mut u8, d.len());
            }
        }

        let ed = unsafe { &mut *(ed_addr as *mut EndpointDescriptor) };
        *ed = EndpointDescriptor::new(
            device.address,
            0,
            device.ep0_max_packet,
            device.speed == UsbSpeed::Low,
            None,
        );

        let status_slot = if data_len > 0 { 2 } else { 1 };
        let next = |slot| self.td_addr(slot + 1);
        // SAFETY: the TDs are in the DMA buffer, each in its own slot, and the
        // controller has none of them now.
        let [setup_td, data_td, status_td] =
            [0, 1, status_slot].map(|slot| self.td_addr(slot) as *mut TransferDescriptor);
        unsafe {
            setup_td.write(TransferDescriptor::setup(setup_addr, next(0)));
            if data_len > 0 {
                data_td.write(TransferDescriptor::data(
                    data_buffer,
                    data_len,
                    is_in,
                    true,
                    next(1),
                ));
            }
            status_td.write(TransferDescriptor::status(
                data_len == 0 || !is_in,
                next(status_slot),
            ));
        }
        let tail = next(status_slot);
        ed.head_td = self.td_addr(0);
        ed.tail_td = tail;

        flush_cache_range(u64::from(setup_addr), 8);
        flush_cache_range(u64::from(ed_addr), size_of_val(ed));
        for slot in 0..=status_slot {
            flush_cache_range(
                u64::from(self.td_addr(slot)),
                size_of::<TransferDescriptor>(),
            );
        }
        if data_len > 0 {
            if is_in {
                invalidate_cache_range(u64::from(data_buffer), data_len);
            } else {
                flush_cache_range(u64::from(data_buffer), data_len);
            }
        }
        barrier::dma_write();

        self.set_first_ed(List::Control, ed_addr);

        self.regs().hccommandstatus.write(HCCOMMANDSTATUS::CLF::SET);

        // SAFETY: the ED is published, so access the hardware-written HeadP through its cell.
        let (head, _) = unsafe { EndpointDescriptor::links_at(ed_addr) };
        let completed = Self::wait_for_ed(ed_addr, head, tail);
        self.unlink_ed(List::Control)?;
        if !completed {
            return Err(UsbError::Timeout);
        }

        for slot in 0..=status_slot {
            let td_addr = self.td_addr(slot);
            invalidate_cache_range(u64::from(td_addr), size_of::<TransferDescriptor>());
            // SAFETY: the TD was set up above, and the controller is done with it.
            unsafe { &*(td_addr as *const TransferDescriptor) }.result()?;
        }

        if let Some(d) = data
            && is_in
        {
            // SAFETY: as above. Without data, this is the STATUS TD, which has
            // no buffer.
            let transferred = unsafe { &*data_td }
                .transferred(data_buffer, data_len)
                .ok_or(UsbError::TransactionError)?;
            invalidate_cache_range(u64::from(data_buffer), transferred);
            // SAFETY: `transferred` is at most `data_len`, the length of both.
            unsafe {
                ptr::copy_nonoverlapping(data_buffer as *const u8, d.as_mut_ptr(), transferred);
            }
            return Ok(transferred);
        }

        Ok(data_len)
    }
}

impl UsbController for OhciController {
    fn controller_type(&self) -> &'static str {
        "OHCI"
    }

    fn pci_address(&self) -> PciAddress {
        self.pci_address
    }

    fn control_transfer(
        &mut self,
        device: u8,
        request_type: u8,
        request: u8,
        value: u16,
        index: u16,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        let target = self
            .get_device(device)
            .ok_or(UsbError::DeviceNotFound)?
            .target();
        self.control_transfer_internal(target, request_type, request, value, index, data)
    }

    fn get_device_mut(&mut self, address: u8) -> Option<&mut UsbDevice> {
        self.devices
            .iter_mut()
            .find_map(|h| h.as_mut().filter(|h| h.address == address))
    }

    fn bulk_transfer(
        &mut self,
        device: u8,
        endpoint: u8,
        is_in: bool,
        data: &mut [u8],
    ) -> Result<usize, UsbError> {
        if self.dma_quarantined {
            return Err(UsbError::NotReady);
        }
        let dev = self.get_device(device).ok_or(UsbError::DeviceNotFound)?;

        let pipe = dev.bulk(endpoint, is_in)?;
        let ep_info = pipe.info;

        let max_packet = ep_info.max_packet_size;
        let address = dev.address;
        let is_low_speed = dev.speed == UsbSpeed::Low;
        if data.is_empty() {
            return Ok(0);
        }
        const MAX_PER_TD: usize = 4096;

        let ed_addr = self.ed_addr();
        let data_buffer = self.data_addr();

        // The ED stays on the list for the whole transfer. Two TDs take turns:
        // the one at TailP is not the controller's until TailP moves on. By
        // then the controller has retired the other TD, so it is done with this
        // one. It does not follow its done queue, which the driver ignores.
        // SAFETY: the DMA buffer is aligned and large enough, and no list has
        // an ED or TD in it now.
        let ed = unsafe { &mut *(ed_addr as *mut EndpointDescriptor) };
        *ed = EndpointDescriptor::new(
            address,
            endpoint,
            max_packet,
            is_low_speed,
            Some(if is_in { Direction::In } else { Direction::Out }),
        );
        ed.tail_td = self.td_addr(0);
        ed.head_td = ed.tail_td
            | if pipe.toggle {
                EndpointDescriptor::HEAD_TOGGLE
            } else {
                0
            };
        flush_cache_range(u64::from(ed_addr), size_of_val(ed));
        self.set_first_ed(List::Bulk, ed_addr);
        // SAFETY: the ED is live and no CPU reference to the descriptor remains.
        let (head, tail) = unsafe { EndpointDescriptor::links_at(ed_addr) };

        let mut done = 0;
        let mut slot = 0;
        let result = loop {
            let chunk = (data.len() - done).min(MAX_PER_TD);
            if !is_in {
                // SAFETY: the buffer holds `MAX_PER_TD` bytes, and no TD that
                // the controller has points to it.
                unsafe {
                    ptr::copy_nonoverlapping(data[done..].as_ptr(), data_buffer as *mut u8, chunk);
                }
                flush_cache_range(u64::from(data_buffer), chunk);
            } else {
                invalidate_cache_range(u64::from(data_buffer), chunk);
            }

            // SAFETY: both TDs are in the DMA buffer. This one is at TailP.
            let td_addr = self.td_addr(slot);
            let td = td_addr as *mut TransferDescriptor;
            slot ^= 1;
            let next = self.td_addr(slot);
            let toggle = head.get() & EndpointDescriptor::HEAD_TOGGLE != 0;
            // SAFETY: this aligned TD slot is still at TailP and is not published yet.
            unsafe {
                td.write(TransferDescriptor::data(
                    data_buffer,
                    chunk,
                    is_in,
                    toggle,
                    next,
                ))
            };
            flush_cache_range(u64::from(td_addr), size_of::<TransferDescriptor>());
            barrier::dma_write();
            tail.set(next);
            flush_cache_range(u64::from(ed_addr), size_of::<EndpointDescriptor>());
            barrier::mmio_write();
            self.regs().hccommandstatus.write(HCCOMMANDSTATUS::BLF::SET);

            if !Self::wait_for_ed(ed_addr, head, next) {
                break Err(UsbError::Timeout);
            }
            invalidate_cache_range(u64::from(td_addr), size_of::<TransferDescriptor>());
            // SAFETY: HeadP advanced or halted, and the controller is done with this TD.
            let td = unsafe { &*td };
            if let Err(error) = td.result() {
                break Err(error);
            }
            let Some(transferred) = td.transferred(data_buffer, chunk) else {
                break Err(UsbError::TransactionError);
            };
            if is_in {
                invalidate_cache_range(u64::from(data_buffer), transferred);
                // SAFETY: `transferred` is at most `chunk`.
                unsafe {
                    ptr::copy_nonoverlapping(
                        data_buffer as *const u8,
                        data[done..].as_mut_ptr(),
                        transferred,
                    );
                }
            }
            done += transferred;
            if transferred < chunk || done == data.len() {
                break Ok(done);
            }
        };

        self.unlink_ed(List::Bulk)?;
        invalidate_cache_range(u64::from(ed_addr), size_of::<EndpointDescriptor>());
        let head = head.get();
        let toggle = if head & !0xf == tail.get() {
            head & EndpointDescriptor::HEAD_TOGGLE != 0
        } else {
            // The TD before TailP timed out.
            let td_addr = self.td_addr(slot ^ 1);
            invalidate_cache_range(u64::from(td_addr), size_of::<TransferDescriptor>());
            // SAFETY: the loop set up this TD, and no list has it any more.
            unsafe { &*(td_addr as *const TransferDescriptor) }.next_toggle()
        };
        if let Some(dev) = self.get_device_mut(device) {
            dev.set_bulk_toggle(is_in, toggle);
        }
        result
    }

    fn devices(&self) -> &[Option<UsbDevice>] {
        &self.devices
    }
}

impl OhciController {
    fn reset_controller(&mut self) -> bool {
        self.regs().hccontrol.modify(
            HCCONTROL::PLE::CLEAR
                + HCCONTROL::CLE::CLEAR
                + HCCONTROL::BLE::CLEAR
                + HCCONTROL::IE::CLEAR,
        );

        self.regs().hccommandstatus.write(HCCOMMANDSTATUS::HCR::SET);
        let reset_ok = wait_for(100, || {
            !self.regs().hccommandstatus.is_set(HCCOMMANDSTATUS::HCR)
        });

        self.regs().hccontrol.set(0);
        crate::time::delay_ms(10);
        reset_ok
    }

    pub fn cleanup(&mut self) {
        log::debug!("OHCI cleanup: stopping and resetting controller");
        if !self.reset_controller() {
            log::warn!("OHCI cleanup: HCR did not clear within timeout");
        }
        log::debug!("OHCI cleanup complete");
    }
}

impl PortController for OhciController {
    fn root_ports(&self) -> (RootKind, u8) {
        (RootKind::Ohci, self.num_ports)
    }

    fn legacy_devices(&mut self) -> Option<(&mut [Option<UsbDevice>], &mut u8)> {
        Some((&mut self.devices, &mut self.next_address))
    }

    fn legacy_control(
        &mut self,
        device: &UsbDevice,
        request: Control,
        data: Option<&mut [u8]>,
    ) -> Result<usize, UsbError> {
        self.control_transfer_internal(
            device.target(),
            request.ty,
            request.request,
            request.value,
            request.index,
            data,
        )
    }

    #[cfg_attr(
        not(feature = "xhci"),
        expect(
            clippy::needless_update,
            reason = "extra fields exist when the xhci feature is enabled"
        )
    )]
    fn root_status(&self, port: u8) -> RootStatus {
        let status = self.port(port).portsc.extract();
        RootStatus {
            connected: status.is_set(HCRHPORTSTATUS::CCS),
            changed: status.is_set(HCRHPORTSTATUS::CSC),
            enabled: status.is_set(HCRHPORTSTATUS::PES),
            resetting: status.is_set(HCRHPORTSTATUS::PRS),
            low_speed: status.is_set(HCRHPORTSTATUS::LSDA),
            ..RootStatus::default()
        }
    }

    fn root_command(&mut self, port: u8, command: RootCommand) {
        self.port(port).portsc.write(match command {
            RootCommand::ClearChanges => {
                HCRHPORTSTATUS::CSC::SET
                    + HCRHPORTSTATUS::PESC::SET
                    + HCRHPORTSTATUS::PSSC::SET
                    + HCRHPORTSTATUS::OCIC::SET
                    + HCRHPORTSTATUS::PRSC::SET
            }
            RootCommand::Reset => HCRHPORTSTATUS::PRS::SET,
            RootCommand::AckReset => HCRHPORTSTATUS::PRSC::SET,
            // Writing bit 0 clears Port Enable (reading it reports CCS).
            RootCommand::Disable => HCRHPORTSTATUS::CCS::SET,
            _ => unreachable!(),
        });
    }
}
