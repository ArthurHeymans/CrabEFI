use crate::RuntimeImageSource;

pub const BUNDLED_RUNTIME_IMAGE: RuntimeImageSource<'static> = RuntimeImageSource {
    bytes: crabefi_runtime_bundle::IMAGE,
    expected_sha256: crabefi_runtime_bundle::SHA256,
};
