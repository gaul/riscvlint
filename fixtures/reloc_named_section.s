// Integration fixture for relocations against a section other than
// .text. The empty .text before it shares its file offset, as in the
// kernel's entry.o, and must not take the relocations' place.
//
// `.option norvc` keeps the unrelocated jalr four bytes.

    .option norvc
    .text
    .section .irqentry.text, "ax", @progbits
    .globl  _start
    .p2align 1
_start:

    // 1) Not reported: `call` is auipc ra + jalr ra, 0(ra), both relocated.
    call    elsewhere

    // 2) Reported: nothing relocates this ret, so it compresses.
    ret
