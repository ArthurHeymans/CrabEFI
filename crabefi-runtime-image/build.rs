//! Link arguments of the payload MM image. `crabefi-runtime-build` passes those
//! of the runtime images.

fn main() {
    let target = std::env::var("TARGET").unwrap_or_default();
    if target != "x86_64-unknown-none" || std::env::var_os("CARGO_FEATURE_MM").is_none() {
        return;
    }
    let script = "link/x86_64-mm.ld";
    println!("cargo:rerun-if-changed={script}");
    for argument in [
        "-Tlink/x86_64-mm.ld",
        "-nostdlib",
        "-z",
        "defs",
        "--no-undefined",
        "--build-id=none",
        "--emit-relocs",
    ] {
        println!("cargo:rustc-link-arg={argument}");
    }
}
