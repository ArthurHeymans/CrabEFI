use core::sync::atomic::{AtomicBool, Ordering};

use x86_64::instructions::random::RdRand;

static RNG_AVAILABLE: AtomicBool = AtomicBool::new(false);

/// Maximum number of RDRAND retries per Intel SDM Section 7.3.17
const RDRAND_RETRY_LIMIT: usize = 10;

const RDRAND_TEST_SAMPLES: usize = 8;

const RDRAND_MIN_CHANGE: usize = 5;

pub fn rdrand64() -> Option<u64> {
    rdrand64_with(RdRand::new()?)
}

fn rdrand64_with(rng: RdRand) -> Option<u64> {
    (0..RDRAND_RETRY_LIMIT).find_map(|_| rng.get_u64())
}

fn samples_vary(samples: &[u64; RDRAND_TEST_SAMPLES]) -> bool {
    samples.windows(2).filter(|pair| pair[0] != pair[1]).count() >= RDRAND_MIN_CHANGE
}

/// Detects broken RDRAND implementations such as AMD Zen 3 returning all-1s or
/// suspend/resume bugs.
fn test_rdrand(rng: RdRand) -> bool {
    let mut samples = [0; RDRAND_TEST_SAMPLES];
    for sample in &mut samples {
        let Some(value) = rdrand64_with(rng) else {
            return false;
        };
        *sample = value;
    }
    samples_vary(&samples)
}

pub fn init() {
    let available = RdRand::new().is_some_and(test_rdrand);
    RNG_AVAILABLE.store(available, Ordering::Relaxed);

    if is_supported() {
        log::info!("RDRAND available (SP800-90 CTR-256)");
    } else {
        log::warn!("RDRAND not available or broken");
    }
}

pub fn is_supported() -> bool {
    RNG_AVAILABLE.load(Ordering::Relaxed)
}

pub fn fill_random(buffer: &mut [u8]) -> bool {
    if buffer.is_empty() {
        return true;
    }
    let Some(rng) = RdRand::new() else {
        return false;
    };
    let mut i = 0;
    while i < buffer.len() {
        match rdrand64_with(rng) {
            Some(val) => {
                let bytes = val.to_le_bytes();
                let remaining = buffer.len() - i;
                let to_copy = core::cmp::min(remaining, 8);
                buffer[i..i + to_copy].copy_from_slice(&bytes[..to_copy]);
                i += to_copy;
            }
            None => return false,
        }
    }
    true
}
