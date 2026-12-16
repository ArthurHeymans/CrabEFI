//! Request protocol between ring 0 (boot code and the runtime image proxy)
//! and the runtime image's payload MM build, through a buffer in normal RAM.

/// Request header at the start of the communication buffer. The name area
/// follows at [`NAME_OFFSET`], the data area at [`DATA_OFFSET`].
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Request {
    pub magic: u64,
    pub version: u32,
    pub command: u32,
    /// EFI status; [`STATUS_PENDING`] until MM answers.
    pub status: u64,
    pub guid: [u8; 16],
    pub attributes: u32,
    /// Bytes in the name area, including the terminator (in and out).
    pub name_size: u32,
    /// Bytes in the data area (in: capacity or payload, out: actual/required).
    pub data_size: u64,
    pub maximum_storage: u64,
    pub remaining_storage: u64,
    pub maximum_variable: u64,
    /// Flash offset for the firmware commands.
    pub offset: u64,
}

pub const COMM_MAGIC: u64 = 0x0056_4d4d_4241_5243; // "CRABMMV\0"
pub const COMM_VERSION: u32 = 2;
pub const NAME_OFFSET: u64 = 0x100;
pub const NAME_CAPACITY: usize = 0x200;
pub const DATA_OFFSET: u64 = NAME_OFFSET + NAME_CAPACITY as u64;
/// Largest data payload MM accepts in one request, whatever the buffer size.
pub const DATA_MAX: usize = 48 * 1024;
pub const STATUS_PENDING: u64 = u64::MAX;

pub mod command {
    /// Reply `attributes`: bit 0 when MM writes the flash through coreboot's
    /// flash services (else it drives the flash itself), bit 1 when those
    /// services also cover firmware in this boot (capsule update).
    pub const PING: u32 = 1;
    pub const GET_VARIABLE: u32 = 2;
    pub const GET_NEXT_VARIABLE_NAME: u32 = 3;
    pub const SET_VARIABLE: u32 = 4;
    pub const QUERY_VARIABLE_INFO: u32 = 5;
    /// No more firmware-only operations (before the first boot option runs).
    pub const READY_TO_BOOT: u32 = 6;
    /// Only runtime-accessible variables from now on.
    pub const EXIT_BOOT_SERVICES: u32 = 7;

    // Firmware-only commands: rejected once READY_TO_BOOT or EXIT_BOOT_SERVICES
    // was seen, i.e. before any boot option or other third-party code ran.

    /// Physical-presence setup action: `attributes` names the bridge
    /// authorization (`bridge_operation::AUTHORIZE_SETUP_*`), `data_size` is 1
    /// to open and 0 to close it.
    pub const SETUP_AUTHORIZE: u32 = 8;
    /// Erase `data_size` bytes at flash `offset` (outside the variable store).
    pub const FIRMWARE_ERASE: u32 = 9;
    /// Program the data area to flash `offset` (outside the variable store).
    pub const FIRMWARE_WRITE: u32 = 10;
    /// SetVariable without the protected-variable check, for firmware status
    /// variables such as ESRT last-attempt and capsule results. Never for
    /// Secure Boot key databases.
    pub const SET_FIRMWARE_VARIABLE: u32 = 11;
    /// Before ExitBootServices only, for PK, KEK, db and dbx: the timestamp an
    /// authenticated write to `guid`/name must be newer than, i.e. its last
    /// authenticated write, including the record an authenticated deletion
    /// leaves. NOT_FOUND when there is none; else the 16-byte
    /// timestamp is in `maximum_storage` and `remaining_storage`, see
    /// [`super::unpack_timestamp`].
    pub const AUTH_TIMESTAMP: u32 = 12;
    /// Firmware phase only: read `data_size` bytes at flash `offset` into
    /// the data area, through the same flash access the firmware writes
    /// use (the whole flash, not just the part mapped below 4 GiB).
    pub const FIRMWARE_READ: u32 = 13;
}

/// Carry a 16-byte EFI timestamp in the `maximum_storage` and
/// `remaining_storage` reply fields of [`command::AUTH_TIMESTAMP`].
pub fn pack_timestamp(bytes: [u8; 16], reply: &mut Request) {
    let (low, high) = bytes.split_at(8);
    reply.maximum_storage = u64::from_le_bytes(low.try_into().unwrap_or_default());
    reply.remaining_storage = u64::from_le_bytes(high.try_into().unwrap_or_default());
}

/// The timestamp [`pack_timestamp`] stored in `reply`.
pub fn unpack_timestamp(reply: &Request) -> [u8; 16] {
    let mut bytes = [0u8; 16];
    bytes[..8].copy_from_slice(&reply.maximum_storage.to_le_bytes());
    bytes[8..].copy_from_slice(&reply.remaining_storage.to_le_bytes());
    bytes
}

/// Smallest variable store region (coreboot's SMMSTORE) the MM build serves.
/// It keeps two halves, each whole 4 KiB erase blocks large enough for the
/// EDK2 store headers and one record of the largest variable.
pub const MIN_STORE_SIZE: u64 = {
    const STORE_HEADERS: usize = 0x48 + 0x1c;
    const LARGEST_RECORD: usize =
        60 + (crate::MAX_VARIABLE_NAME_LEN + 1) * 2 + crate::MAX_VARIABLE_DATA_SIZE + 4;
    2 * ((STORE_HEADERS + LARGEST_RECORD).div_ceil(4096) * 4096) as u64
};

/// `status` of a request that is filled in or given up: MM skips it.
pub const STATUS_IDLE: u64 = u64::MAX - 1;
/// `status` once MM claimed a pending request (atomically, before it reads
/// anything else): ring 0 must not touch the buffer until MM answers.
pub const STATUS_BUSY: u64 = u64::MAX - 2;
/// Byte offset of [`Request::status`] in the buffer.
pub const STATUS_OFFSET: u64 = core::mem::offset_of!(Request, status) as u64;
/// Encoded size of [`Request`].
pub const REQUEST_SIZE: usize = core::mem::size_of::<Request>();
const _: () = assert!(REQUEST_SIZE == 88 && STATUS_OFFSET == 16);

/// SMIs raised for one request before it is given up. Hardware can deliver
/// an SMI late or lose it.
pub const SMI_ATTEMPTS: u32 = 3;
/// Status polls after each SMI; [`Transport::pause`] waits about 10 µs, so
/// this is about 50 ms.
pub const POLLS_PER_SMI: u32 = 5_000;

impl Request {
    /// The little-endian layout MM reads from the buffer.
    pub fn to_bytes(&self) -> [u8; REQUEST_SIZE] {
        let mut out = [0u8; REQUEST_SIZE];
        let mut at = 0;
        let mut put = |bytes: &[u8]| {
            out[at..at + bytes.len()].copy_from_slice(bytes);
            at += bytes.len();
        };
        put(&self.magic.to_le_bytes());
        put(&self.version.to_le_bytes());
        put(&self.command.to_le_bytes());
        put(&self.status.to_le_bytes());
        put(&self.guid);
        put(&self.attributes.to_le_bytes());
        put(&self.name_size.to_le_bytes());
        put(&self.data_size.to_le_bytes());
        put(&self.maximum_storage.to_le_bytes());
        put(&self.remaining_storage.to_le_bytes());
        put(&self.maximum_variable.to_le_bytes());
        put(&self.offset.to_le_bytes());
        out
    }

    pub fn from_bytes(bytes: &[u8; REQUEST_SIZE]) -> Self {
        let u32_at = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap_or([0; 4]));
        let u64_at = |at: usize| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap_or([0; 8]));
        let mut guid = [0u8; 16];
        guid.copy_from_slice(&bytes[24..40]);
        Self {
            magic: u64_at(0),
            version: u32_at(8),
            command: u32_at(12),
            status: u64_at(16),
            guid,
            attributes: u32_at(40),
            name_size: u32_at(44),
            data_size: u64_at(48),
            maximum_storage: u64_at(56),
            remaining_storage: u64_at(64),
            maximum_variable: u64_at(72),
            offset: u64_at(80),
        }
    }
}

/// The ring-0 side's access to the buffer shared with MM. Implementations
/// do the volatile accesses; [`exchange`] owns the protocol.
pub trait Transport {
    /// Copy `bytes` to `offset` in the buffer.
    fn write(&mut self, offset: u64, bytes: &[u8]);
    /// Copy from `offset` in the buffer.
    fn read(&mut self, offset: u64, bytes: &mut [u8]);
    /// Atomically replace a `current` status with `new`; return the status
    /// found.
    fn compare_exchange_status(&mut self, current: u64, new: u64) -> u64;
    /// Load the status (acquire: MM's reply fields are visible after it).
    fn read_status(&mut self) -> u64;
    /// Store `status` (release: everything written before is visible to MM
    /// once it sees the status).
    fn write_status(&mut self, status: u64);
    /// Raise the software SMI that makes MM look at the buffer.
    fn raise_smi(&mut self);
    /// Wait about 10 µs between status polls.
    fn pause(&mut self);
}

/// Result of [`exchange`].
#[derive(Clone, Copy)]
pub enum Outcome {
    /// MM answered; `reply` holds its status and output fields.
    Answered {
        reply: Request,
        /// SMIs raised (1 when the first one was handled).
        smis: u32,
        /// Polls after the last SMI before the answer showed up.
        polls: u32,
    },
    /// MM never answered. The request was withdrawn, so a late SMI cannot
    /// run it with the next request's name or data.
    Lost,
}

/// One request/reply round trip.
///
/// The request is only marked [`STATUS_PENDING`] once its name, data and
/// header are in place. MM claims it atomically ([`STATUS_BUSY`]) before it
/// reads anything else, and stores its answer status last. A request MM did
/// not claim is withdrawn before returning, so a late SMI cannot run it with
/// the next request's name or data; one MM claimed is waited for, and while
/// it stays claimed the buffer is not reused. Callers check the name and data
/// sizes against the buffer.
pub fn exchange(
    transport: &mut dyn Transport,
    request: Request,
    name: &[u16],
    data: &[u8],
) -> Outcome {
    // MM still owns the buffer for an earlier request.
    if transport.read_status() == STATUS_BUSY {
        return Outcome::Lost;
    }
    // A request left pending by an earlier caller must not run with what
    // follows. MM may claim it right now; then wait for it.
    if transport.compare_exchange_status(STATUS_PENDING, STATUS_IDLE) == STATUS_BUSY
        && !wait_while_busy(transport)
    {
        return Outcome::Lost;
    }
    transport.write_status(STATUS_IDLE);
    let mut name_bytes = [0u8; NAME_CAPACITY];
    for (bytes, unit) in name_bytes.as_chunks_mut::<2>().0.iter_mut().zip(name) {
        *bytes = unit.to_le_bytes();
    }
    transport.write(
        NAME_OFFSET,
        &name_bytes[..(name.len() * 2).min(NAME_CAPACITY)],
    );
    transport.write(DATA_OFFSET, data);
    let header = Request {
        magic: COMM_MAGIC,
        version: COMM_VERSION,
        status: STATUS_IDLE,
        ..request
    }
    .to_bytes();
    // The status word is written only atomically, above and below.
    let status = STATUS_OFFSET as usize..STATUS_OFFSET as usize + 8;
    transport.write(0, &header[..status.start]);
    transport.write(status.end as u64, &header[status.end..]);
    transport.write_status(STATUS_PENDING);
    for smis in 1..=SMI_ATTEMPTS {
        transport.raise_smi();
        for polls in 0..=POLLS_PER_SMI {
            let status = transport.read_status();
            if status != STATUS_PENDING && status != STATUS_BUSY {
                return answered(transport, smis, polls);
            }
            transport.pause();
        }
    }
    // Withdraw the request unless MM took it meanwhile; if it did, its
    // answer is still coming.
    match transport.compare_exchange_status(STATUS_PENDING, STATUS_IDLE) {
        STATUS_PENDING => Outcome::Lost,
        STATUS_BUSY if !wait_while_busy(transport) => Outcome::Lost,
        _ => answered(transport, SMI_ATTEMPTS, POLLS_PER_SMI),
    }
}

/// Wait for MM to answer a request it claimed; `false` if it never does.
fn wait_while_busy(transport: &mut dyn Transport) -> bool {
    for _ in 0..SMI_ATTEMPTS * POLLS_PER_SMI {
        if transport.read_status() != STATUS_BUSY {
            return true;
        }
        transport.pause();
    }
    false
}

fn answered(transport: &mut dyn Transport, smis: u32, polls: u32) -> Outcome {
    let mut reply = [0u8; REQUEST_SIZE];
    transport.read(0, &mut reply);
    Outcome::Answered {
        reply: Request::from_bytes(&reply),
        smis,
        polls,
    }
}

/// The communication buffer in RAM, shared between ring 0 and MM.
///
/// Both sides copy through it byte by byte with volatile accesses, because
/// the other side changes it behind the compiler's back. A compiler fence
/// follows every write and precedes every read, and the status word is only
/// touched as an [`AtomicU64`](core::sync::atomic::AtomicU64): byte copies
/// refuse to write it and read it with one atomic load. The buffer is not `Sync`, so one side copies through
/// one handle at a time.
#[cfg(target_has_atomic = "64")]
pub struct CommBuffer {
    base: u64,
    size: u64,
    _not_sync: core::marker::PhantomData<core::cell::Cell<()>>,
}

#[cfg(target_has_atomic = "64")]
#[allow(unsafe_code)]
#[expect(
    clippy::disallowed_methods,
    reason = "the MM communication buffer accessor: byte-wise volatile copies"
)]
impl CommBuffer {
    /// # Safety
    /// `base..base + size` must be the communication buffer, mapped,
    /// 8-byte aligned, at least [`REQUEST_SIZE`] bytes and shared only
    /// between ring 0 and MM while the value lives.
    pub unsafe fn new(base: u64, size: u64) -> Self {
        Self {
            base,
            size,
            _not_sync: core::marker::PhantomData,
        }
    }

    fn address(&self, offset: u64, len: usize) -> Option<u64> {
        let end = offset.checked_add(len as u64)?;
        (end <= self.size).then(|| self.base + offset)
    }

    /// Copy `bytes` to `offset`, one byte at a time in ascending order.
    /// Returns `false`, writing nothing, when the range leaves the buffer or
    /// overlaps the status word.
    pub fn write(&self, offset: u64, bytes: &[u8]) -> bool {
        let Some(address) = self.address(offset, bytes.len()) else {
            return false;
        };
        let end = offset + bytes.len() as u64;
        if offset < STATUS_OFFSET + 8 && STATUS_OFFSET < end {
            return false;
        }
        for (i, &byte) in bytes.iter().enumerate() {
            // SAFETY: inside the buffer `new` was given.
            unsafe { core::ptr::write_volatile((address + i as u64) as *mut u8, byte) };
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        true
    }

    /// Copy from `offset` into `out`, one byte at a time in ascending order.
    /// Bytes of the status word come from one atomic load of it.
    /// Returns `false`, zeroing `out`, when the range leaves the buffer.
    pub fn read(&self, offset: u64, out: &mut [u8]) -> bool {
        let Some(address) = self.address(offset, out.len()) else {
            out.fill(0);
            return false;
        };
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
        let status = STATUS_OFFSET..STATUS_OFFSET + 8;
        let end = offset + out.len() as u64;
        let status_bytes = (offset < status.end && status.start < end).then(|| {
            self.status()
                .load(core::sync::atomic::Ordering::Acquire)
                .to_ne_bytes()
        });
        for (i, byte) in out.iter_mut().enumerate() {
            let at = offset + i as u64;
            *byte = match status_bytes {
                Some(word) if status.contains(&at) => word[(at - status.start) as usize],
                // SAFETY: inside the buffer `new` was given.
                _ => unsafe { core::ptr::read_volatile((address + i as u64) as *const u8) },
            };
        }
        true
    }

    /// The [`Request::status`] word.
    pub fn status(&self) -> &core::sync::atomic::AtomicU64 {
        // SAFETY: the status word is 8-byte aligned inside the buffer `new`
        // was given. A locked access is atomic against the other side on
        // another CPU, and no SMI splits it on this one.
        unsafe { core::sync::atomic::AtomicU64::from_ptr((self.base + STATUS_OFFSET) as *mut u64) }
    }
}

/// The communication buffer seen from ring 0, plus the SMI and the wait that
/// only the caller knows how to do.
#[cfg(target_has_atomic = "64")]
pub struct SharedBuffer<'a> {
    comm: CommBuffer,
    raise_smi: &'a mut dyn FnMut(),
    pause: &'a mut dyn FnMut(),
}

#[cfg(target_has_atomic = "64")]
impl<'a> SharedBuffer<'a> {
    /// # Safety
    /// As for [`CommBuffer::new`].
    #[allow(unsafe_code)]
    pub unsafe fn new(
        base: u64,
        size: u64,
        raise_smi: &'a mut dyn FnMut(),
        pause: &'a mut dyn FnMut(),
    ) -> Self {
        Self {
            // SAFETY: the caller upholds `CommBuffer::new`'s contract.
            comm: unsafe { CommBuffer::new(base, size) },
            raise_smi,
            pause,
        }
    }
}

#[cfg(target_has_atomic = "64")]
impl Transport for SharedBuffer<'_> {
    fn write(&mut self, offset: u64, bytes: &[u8]) {
        self.comm.write(offset, bytes);
    }

    fn read(&mut self, offset: u64, bytes: &mut [u8]) {
        self.comm.read(offset, bytes);
    }

    fn compare_exchange_status(&mut self, current: u64, new: u64) -> u64 {
        match self.comm.status().compare_exchange(
            current,
            new,
            core::sync::atomic::Ordering::SeqCst,
            core::sync::atomic::Ordering::SeqCst,
        ) {
            Ok(found) | Err(found) => found,
        }
    }

    fn read_status(&mut self) -> u64 {
        self.comm
            .status()
            .load(core::sync::atomic::Ordering::Acquire)
    }

    fn write_status(&mut self, status: u64) {
        self.comm
            .status()
            .store(status, core::sync::atomic::Ordering::Release);
    }

    fn raise_smi(&mut self) {
        (self.raise_smi)();
    }

    fn pause(&mut self) {
        (self.pause)();
    }
}
