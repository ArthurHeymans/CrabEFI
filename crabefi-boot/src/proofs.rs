//! Kani formal verification proofs for BLS and GRUB parser primitives.
//!
//! Each harness verifies panic-freedom, termination/progress, and structural
//! invariants over all symbolic inputs up to a tractable bound.

use crate::bls::{self, vercmp::vercmp_bytes};
use crate::grub::lexer::{extract_device_var, next_raw_token, normalize_grub_path_bytes};

fn symbolic_bytes<const N: usize>() -> ([u8; N], usize) {
    let buf: [u8; N] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= N);
    (buf, len)
}

/// Convert a symbolic ASCII buffer of length `<= N` into `&str` without
/// unwinding `core::str::from_utf8`'s SWAR/SIMD UTF-8 validation in CBMC.
fn as_ascii_str<const N: usize>(buf: &[u8; N], len: usize) -> &str {
    let slice = &buf[..len];
    for &b in slice {
        kani::assume(b.is_ascii());
    }
    // SAFETY: every byte in `slice` is assumed ASCII (< 0x80), which is valid UTF-8.
    unsafe { core::str::from_utf8_unchecked(slice) }
}

#[kani::proof]
#[kani::unwind(4)]
fn vercmp_is_reflexive_and_antisymmetric() {
    let (a_buf, a_len) = symbolic_bytes::<2>();
    let (b_buf, b_len) = symbolic_bytes::<2>();
    let a = &a_buf[..a_len];
    let b = &b_buf[..b_len];

    // Antisymmetry over all (a, b) also proves reflexivity: when a == b,
    // ord == ord.reverse() holds only for Ordering::Equal.
    assert_eq!(vercmp_bytes(a, b), vercmp_bytes(b, a).reverse());
}

#[kani::proof]
#[kani::unwind(12)]
fn glob_match_is_panic_free_and_matches_wildcards() {
    let (p_buf, p_len) = symbolic_bytes::<3>();
    let (t_buf, t_len) = symbolic_bytes::<3>();
    let pattern = &p_buf[..p_len];
    let text = &t_buf[..t_len];

    let _ = bls::glob_match(pattern, text);
    assert!(bls::glob_match(b"*", text));
    if !text.iter().any(|&b| b == b'*' || b == b'?') {
        assert!(bls::glob_match(text, text));
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn grub_lexer_always_makes_progress_without_panicking() {
    let (buf, len) = symbolic_bytes::<5>();
    let input = as_ascii_str(&buf, len);
    if let Some((_, rest)) = next_raw_token(input) {
        assert!(rest.len() < input.len());
    }
}

#[kani::proof]
#[kani::unwind(8)]
fn grub_path_normalization_never_emits_traversal_or_nul() {
    let (buf, len) = symbolic_bytes::<4>();
    let mut out = [0u8; 4];
    if let Ok(out_len) = normalize_grub_path_bytes(&buf[..len], &mut out) {
        let bytes = &out[..out_len];
        assert!(!bytes.is_empty());
        assert!(bytes.len() <= 4);
        assert!(!bytes.contains(&0));
        assert!(bytes.first() != Some(&b'/'));
        assert!(bytes.last() != Some(&b'/'));
        assert!(!bytes.split(|&b| b == b'/').any(|part| part == b".."));
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn grub_device_var_extraction_is_panic_free_and_valid() {
    let (buf, len) = symbolic_bytes::<6>();
    let input = as_ascii_str(&buf, len);
    if let Some(var) = extract_device_var(input) {
        assert!(!var.is_empty());
        assert!(
            var.as_bytes()
                .iter()
                .all(|&b| b.is_ascii_alphanumeric() || b == b'_')
        );
    }
}

#[kani::proof]
#[kani::unwind(10)]
fn bls_key_value_and_osrel_split_are_panic_free() {
    let (buf, len) = symbolic_bytes::<6>();
    let input = as_ascii_str(&buf, len);
    if let Some((k, v)) = bls::entry::split_key_value(input) {
        assert!(!k.is_empty());
        assert!(!v.is_empty());
    }
    if let Some((k, _)) = bls::osrel::split_assignment(input) {
        assert!(!k.is_empty());
    }
}
