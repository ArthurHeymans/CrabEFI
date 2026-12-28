#!/bin/sh
# Generate the CA constraint host-test certificates with the OpenSSL CLI.
#
# Reuses the TEST ONLY PKI of test-apps/secure-boot-auth-test. The chain is
# constraint-leaf, constraint-sub, constraint-path*, pk (the suite's, pk.der):
#
#   constraint-path0.der  CA that may only issue end-entity certificates
#   constraint-path1.der  the same subject and key, one CA allowed below it
#   constraint-sub.der    CA issued by constraint-path*
#   constraint-unknown.der  constraint-sub with a made-up critical extension
#   constraint-leaf.der   signer with a critical code signing extKeyUsage
#
# Usage: sh gen_constraints.sh   (needs OpenSSL 3.4 or later)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
suite=$here/../../../../../test-apps/secure-boot-auth-test/fixtures
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# issue <name> <subject> <key> <issuer cert> <issuer key> <serial> <extension>...
issue() {
    name=$1 subject=$2 key=$suite/keys/test-only-$3.key.pem
    ca=$4 ca_key=$suite/keys/test-only-$5.key.pem serial=$6
    shift 6
    printf '%s\n' "$@" > "$work/ext"
    openssl req -new -key "$key" -subj "/CN=CrabEFI TEST ONLY $subject" -out "$work/csr"
    openssl x509 -req -in "$work/csr" -sha256 -extfile "$work/ext" \
        -CA "$ca" -CAkey "$ca_key" -set_serial "$serial" \
        -not_before 20200101000000Z -not_after 20500101000000Z -out "$work/$name.pem"
    openssl x509 -in "$work/$name.pem" -outform DER -out "$here/constraint-$name.der"
}

usage="keyUsage=critical,keyCertSign"
pk=$suite/certs/pk.pem
issue path0 "limited CA" db-ca "$pk" pk 0x5EC0200 "$usage" "basicConstraints=critical,CA:TRUE,pathlen:0"
issue path1 "limited CA" db-ca "$pk" pk 0x5EC0201 "$usage" "basicConstraints=critical,CA:TRUE,pathlen:1"
issue sub "sub CA" kek "$work/path1.pem" db-ca 0x5EC0202 "$usage" "basicConstraints=critical,CA:TRUE"
issue unknown "sub CA" kek "$work/path1.pem" db-ca 0x5EC0203 "$usage" \
    "basicConstraints=critical,CA:TRUE" "1.3.6.1.4.1.99999.1=critical,ASN1:NULL"
issue leaf "constraint leaf" db-signer "$work/sub.pem" kek 0x5EC0204 \
    "basicConstraints=critical,CA:FALSE" "extendedKeyUsage=critical,codeSigning"
