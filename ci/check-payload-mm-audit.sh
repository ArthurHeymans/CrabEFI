#!/usr/bin/env bash
# Exercise the mandatory audit through direct Cargo, without the xtask wrapper.
set -euo pipefail
cd "$(dirname "$0")/.."
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/mm.S" <<'EOF'
.text
.globl crabefi_mm_init
crabefi_mm_init:
    # Trap opcode bytes inside a legitimate immediate must not be flagged.
    mov $0xcc0f0b, %eax
#ifdef MID_INSTRUCTION
    jmp crabefi_mm_init+1
#endif
    ret
.globl crabefi_mm_runtime
crabefi_mm_runtime:
    ret
#ifdef PANIC_SYMBOL
crabefi_runtime_panic_is_possible:
    ret
#endif
#ifdef UD2
    ud2
#endif
#ifdef INT3
    int3
#endif
#ifdef BAD_INSTRUCTION
    .byte 0x0f
#endif
#ifdef CONDITIONAL_AT_END
    jz crabefi_mm_runtime
#endif
#ifdef CALL_AT_END
    call crabefi_mm_runtime
#endif
#ifdef EXTRA_TEXT
.section .extra,"ax"
    ret
#endif
.data
#ifdef UNDEFINED
.weak missing_mm_function
    .quad missing_mm_function
#else
    .quad crabefi_mm_runtime
#endif
EOF

link_fixture() {
    cc -c -x assembler-with-cpp "$tmp/mm.S" -o "$tmp/mm.o" "-D$1"
    ld -shared -Bsymbolic --build-id=none --emit-relocs --no-warn-rwx-segments \
        -T crabefi-runtime-image/link/x86_64-mm.ld "$tmp/mm.o" -o "$tmp/$1.elf"
}

build() {
    CRABEFI_MM_ELF="$tmp/$1.elf" cargo check --locked --release \
        --target x86_64-unknown-none -p crabefi-coreboot --features payload-mm
}

reject() {
    if build "$1" > "$tmp/build.log" 2>&1; then
        echo "payload MM audit accepted $1" >&2
        exit 1
    fi
    if ! grep -Fq "payload MM audit failed for $tmp/$1.elf: $2" "$tmp/build.log"; then
        cat "$tmp/build.log" >&2
        exit 1
    fi
}

link_fixture GOOD
build GOOD
link_fixture PANIC_SYMBOL
reject PANIC_SYMBOL 'linked Rust panic symbol crabefi_runtime_panic_is_possible'
link_fixture UD2
reject UD2 'trap instruction Ud2'
link_fixture INT3
reject INT3 'trap instruction Int3'
link_fixture UNDEFINED
reject UNDEFINED 'undefined symbol missing_mm_function'
link_fixture EXTRA_TEXT
reject EXTRA_TEXT 'unexpected executable section .extra'
link_fixture BAD_INSTRUCTION
reject BAD_INSTRUCTION 'invalid x86 instruction'
link_fixture MID_INSTRUCTION
reject MID_INSTRUCTION 'direct branch'
# The bytes after .text (padding, .rodata) are in the same executable segment
# but are not audited, so execution must not continue past the last instruction.
link_fixture CONDITIONAL_AT_END
reject CONDITIONAL_AT_END 'last .text instruction can fall through'
link_fixture CALL_AT_END
reject CALL_AT_END 'last .text instruction can fall through'
strip --strip-all -o "$tmp/stripped.elf" "$tmp/GOOD.elf"
reject stripped 'missing .symtab'

# The loader receives an offset list from .rela.dyn. A fixup into text must
# fail even if the original instructions decode cleanly.
printf '\x01\0\0\0\0\0\0\0\x08\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0' > "$tmp/reloc"
objcopy --update-section .rela.dyn="$tmp/reloc" "$tmp/GOOD.elf" "$tmp/text-relocation.elf"
reject text-relocation 'relocation at 0x1 would modify audited .text'

# A rebuild of the MM image keeps CRABEFI_MM_ELF unchanged. Cargo must
# invalidate the previously successful audit when the file is replaced.
cp "$tmp/GOOD.elf" "$tmp/rebuilt.elf"
build rebuilt
cp "$tmp/UD2.elf" "$tmp/rebuilt.elf"
reject rebuilt 'trap instruction Ud2'

echo 'payload MM audit positive and negative fixtures passed'
