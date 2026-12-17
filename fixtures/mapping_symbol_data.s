// Integration fixture for data in an executable section. The assembler
// marks it with a `$d` mapping symbol and the code after it with `$x`.

    .text
    .globl  _start
    .p2align 1
_start:
    j       1f

    // 1) Not reported: data, though it decodes as addi a0, a0, 1.
    .word   0x00150513
1:

    // 2) Reported: the same word as code.
    .option push
    .option norvc
    addi    a0, a0, 1
    .option pop
    ret
