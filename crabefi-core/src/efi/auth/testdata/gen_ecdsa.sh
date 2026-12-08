#!/bin/sh
# Generate the non-RSA host-test fixtures with the OpenSSL CLI.
#
# Reuses the TEST ONLY PKI of test-apps/secure-boot-auth-test (its keys and
# certs/*.pem); the ECDSA key is created once when missing. ECDSA signatures
# are randomized, so the outputs change on every run.
#
#   ecdsa-p384.der     self-signed ECDSA P-384 CA with db-ca's subject
#   db-ca-cross.der    db-ca's subject and RSA key, issued by pk
#   pk.der             the suite's pk certificate
#   cms-ecdsa-rsa.der  detached CMS over crabefi-pkcs7/testdata/data.bin: an
#                      ECDSA SignerInfo, then a db-signer one; certificates
#                      ecdsa-p384, db-signer and db-ca-cross
#
# Usage: sh gen_ecdsa.sh   (needs OpenSSL 3.4 or later)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$here/../../../../..
suite=$root/test-apps/secure-boot-auth-test/fixtures
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

key=$here/test-only-ecdsa-p384.key.pem
[ -f "$key" ] || openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out "$key"
validity="-not_before 20200101000000Z -not_after 20500101000000Z"

# shellcheck disable=SC2086
openssl req -x509 -new -key "$key" -sha384 -subj "/CN=CrabEFI TEST ONLY db-ca" \
    -set_serial 0x5EC0100 $validity \
    -addext "basicConstraints=critical,CA:TRUE" -out "$work/ecdsa.pem"
openssl req -new -key "$suite/keys/test-only-db-ca.key.pem" \
    -subj "/CN=CrabEFI TEST ONLY db-ca" \
    -addext "basicConstraints=critical,CA:TRUE" -out "$work/cross.csr"
# shellcheck disable=SC2086
openssl x509 -req -in "$work/cross.csr" -copy_extensions copy -sha256 \
    -CA "$suite/certs/pk.pem" -CAkey "$suite/keys/test-only-pk.key.pem" \
    -set_serial 0x5EC0101 $validity -out "$work/cross.pem"
openssl cms -sign -binary -md sha256 -outform DER \
    -in "$root/crabefi-pkcs7/testdata/data.bin" \
    -signer "$work/ecdsa.pem" -inkey "$key" \
    -signer "$suite/certs/db-signer.pem" -inkey "$suite/keys/test-only-db-signer.key.pem" \
    -certfile "$work/cross.pem" -out "$here/cms-ecdsa-rsa.der"

openssl x509 -in "$work/ecdsa.pem" -outform DER -out "$here/ecdsa-p384.der"
openssl x509 -in "$work/cross.pem" -outform DER -out "$here/db-ca-cross.der"
openssl x509 -in "$suite/certs/pk.pem" -outform DER -out "$here/pk.der"
