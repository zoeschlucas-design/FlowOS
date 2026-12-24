.section .text.entry, "ax"
.global _start
.extern kernel_main

_start:
    cli
    /* Set up dedicated 64 KiB 16-byte-aligned kernel stack */
    lea kernel_stack_top(%rip), %rsp
    and $-16, %rsp
    xor %rbp, %rbp

    /* rdi already holds const FlowBootInfo* per System V AMD64 ABI */
    call kernel_main

.Lhalt:
    cli
    hlt
    jmp .Lhalt

.section .bss
.align 16
kernel_stack_bottom:
    .skip 65536
kernel_stack_top:
