// Integration fixture for a branch to a local label in a relocatable
// object. Under relaxation the lla between them leaves the bnez as a
// zero offset and an R_RISCV_RVC_BRANCH, which reads as a branch to
// itself unless the relocation is resolved.

    .text
    .globl  _start
    .p2align 1
_start:
    li      a2, 5
1:
    mv      a0, a2
    lla     a3, _start

    // 1) Not reported: the mv reads it on the next iteration.
    li      a2, 7
    addi    a1, a1, -1
    bnez    a1, 1b
    li      a2, 0
    ret
