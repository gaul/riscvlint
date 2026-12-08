// Integration fixture for check_const_eq_to_addi: a constant loaded
// only to be compared for equality with a register that also dies,
// where c.addi + c.beqz/c.bnez does the comparison in four bytes. Each
// branch lands on, and falls through to, redefinitions of both.

    .text
    .globl  _start
    .p2align 1
_start:

    // c.li + beq: six bytes become four.
    li      a5, 17
    beq     a4, a5, 1f
    li      a4, 1
    li      a5, 1
1:  li      a4, 2
    li      a5, 2

    // 32 needs a wide li, and -32 still fits c.addi: eight become four.
    li      a5, 32
    bne     a5, a4, 2f
    li      a4, 1
    li      a5, 1
2:  li      a4, 2
    li      a5, 2

    // Not reported: a4 read where the branch lands.
    li      a5, 17
    beq     a4, a5, 3f
    li      a5, 1
3:  mv      a0, a4
    li      a4, 2
    li      a5, 2

    // Not reported: t1 is not one of x8-x15, so c.beqz cannot name it.
    li      a5, 17
    beq     t1, a5, 4f
    li      t1, 1
    li      a5, 1
4:  li      t1, 2
    li      a5, 2
    ret
