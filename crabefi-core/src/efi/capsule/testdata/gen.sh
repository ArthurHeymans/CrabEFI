#!/bin/sh
# Generate the capsule-on-disk host-test fixtures with fmaptool, cbfstool, the
# OpenSSL CLI and `./crabefi mkcapsule`. A new test key signs them every time.
#
#   signer.der       certificate of the capsule signer
#   release-6.cap    signed capsule of release 6 for a 4 KiB region RW_SLOT,
#                    which holds the text "release 6"
#   release-6b.cap   the same signed payload in another envelope
#   repeated.cap     release-6.cap with its one item listed twice
#
# Usage: sh gen.sh   (in the nix develop shell)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../../../../..
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 36500 \
    -subj "/CN=CrabEFI test capsule signer" \
    -keyout "$work/key.pem" -out "$work/cert.pem"
openssl x509 -in "$work/cert.pem" -outform DER -out "$here/signer.der"

echo "FLASH 64K { FMAP 4K RW_SLOT 4K COREBOOT(CBFS) }" >"$work/layout.fmd"
fmaptool "$work/layout.fmd" "$work/layout.fmap"
cbfstool "$work/rom" create -M "$work/layout.fmap"
printf 'release 6' >"$work/slot"
truncate -s 4096 "$work/slot"
cbfstool "$work/rom" write -r RW_SLOT -f "$work/slot"
capsule() {
    "$root/crabefi" mkcapsule --rom "$work/rom" --region RW_SLOT \
        --guid 00112233-4455-6677-8899-aabbccddeeff --fw-version 6 \
        --signer-cert "$work/cert.pem" --signer-key "$work/key.pem" "$@"
}
capsule --out "$here/release-6.cap"
capsule --initiate-reset --out "$here/release-6b.cap"

# The item list is not signed: EFI capsule header, FMP header with two items,
# two offsets of the same item, item.
le32() { printf "$(printf '\\%03o' $(($1 & 255)) $(($1 >> 8 & 255)) $(($1 >> 16 & 255)) $(($1 >> 24)))"; }
{
    head -c 24 "$here/release-6.cap"
    le32 $(($(stat -c %s "$here/release-6.cap") + 8))
    le32 1
    le32 $((2 << 16))
    for _ in 1 2; do
        le32 24
        le32 0
    done
    tail -c +45 "$here/release-6.cap"
} >"$here/repeated.cap"
