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
