pub static RUNTIME_IMAGE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/runtime.img"));
include!(concat!(env!("OUT_DIR"), "/runtime_digest.rs"));
