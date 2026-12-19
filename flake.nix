{
  description = "CrabEFI - A minimal UEFI implementation as a coreboot payload";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    flake-utils.url = "github:numtide/flake-utils";
  };

  outputs =
    {
      self,
      nixpkgs,
      flake-utils,
    }:
    flake-utils.lib.eachDefaultSystem (
      system:
      let
        pkgs = import nixpkgs { inherit system; };
        pin = builtins.fromJSON (builtins.readFile ./ci/verus.json);
        platform =
          (if pkgs.stdenv.hostPlatform.isAarch64 then "arm64" else "x86")
          + (if pkgs.stdenv.hostPlatform.isDarwin then "-macos" else "-linux");
        verus = pkgs.stdenvNoCC.mkDerivation {
          pname = "verus";
          inherit (pin) version;
          src = pkgs.fetchurl {
            url = "https://github.com/verus-lang/verus/releases/download/release/${pin.version}/verus-${pin.version}-${platform}.zip";
            sha256 = pin.sha256.${platform};
          };
          nativeBuildInputs = [
            pkgs.unzip
          ]
          ++ pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.autoPatchelfHook;
          # The Verus launcher locates rustc_driver in the pinned rustup sysroot.
          autoPatchelfIgnoreMissingDeps = [ "librustc_driver-*.so" ];
          buildInputs = pkgs.lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.stdenv.cc.cc.lib;
          dontStrip = true;
          installPhase = ''
            mkdir -p "$out"
            cp -r . "$out/"
          '';
        };
      in
      {
        packages.verus = verus;
        devShells.default = pkgs.mkShell {
          VERUS_ROOT = verus;
          buildInputs = with pkgs; [
            # Rust and the verification toolchain manifest
            rustup
            jq

            # QEMU and TPM emulator for testing
            qemu
            swtpm

            # Disk image tools
            parted
            mtools
            dosfstools

            # coreboot tools for adding payload
            coreboot-utils

            # RISC-V cross-binutils for ELF-to-PE/COFF conversion
            # (Rust has no riscv64gc-unknown-uefi target)
            pkgsCross.riscv64.buildPackages.binutils

            # Test capsule signing (ab-update-test)
            openssl

            # Compression/archive tools for firmware and SCT assets
            zstd
            p7zip
          ];

          # Rust is managed by rustup via rust-toolchain.toml files
          shellHook = ''
            echo "CrabEFI development environment"
            echo ""
            echo "Rust is managed by rustup via the rust-toolchain.toml file."
            echo ""
            echo "Run './crabefi --help' for build commands"
          '';
        };
      }
    );
}
