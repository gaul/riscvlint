// Integration fixture for a kernel module's patch sites, laid out as
// arch/riscv's ALTERNATIVE() and arch_static_branch() lay them out. An
// .alternative entry names the code the kernel replaces at boot, its
// replacement and their length; a __jump_table entry names the nop or j
// it toggles. All are kept four bytes wide under `.option norvc` so they
// can be rewritten, so none is compressible.
//
// `.option norvc` keeps the control's j four bytes too.

    .option norvc
    .text
    .globl  _start
    .p2align 1
_start:

    // 1) Not reported: an alternative's original code, a j over the
    //    path the patch would take.
886:
    j       887f
    nop
887:
    .pushsection .alternative, "a"
    .4byte  886b - .
    .4byte  888f - .
    .2byte  0
    .2byte  889f - 888f
    .4byte  0
    .popsection
    .pushsection .text.alt, "ax"
888:
    addi    a0, a0, 1
    nop
889:
    .popsection

    // 2) Not reported: the same, with the length left to an
    //    R_RISCV_ADD16/SUB16 pair the way GCC leaves it.
884:
    j       885f
    nop
885:
    .pushsection .alternative, "a"
    .4byte  884b - .
    .4byte  888b - .
    .2byte  0
4:
    .2byte  0
    .reloc  4b, R_RISCV_ADD16, 889b
    .reloc  4b, R_RISCV_SUB16, 888b
    .4byte  0
    .popsection

    // 3) Not reported: a jump label, the j the kernel turns into a nop.
1:
    j       2f
    .pushsection __jump_table, "aw"
    .p2align 3
    .4byte  1b - .
    .4byte  2f - .
    .8byte  0
    .popsection
2:

    // 4) Reported: an ordinary j, which nothing rewrites.
    j       3f
3:
    ret

    // 5) Not reported: the li of a0, which the label's target reads. The
    //    nop may become a j there, so a0 is live past it.
    .option push
    .option rvc
    li      a0, 1
    addi    a1, a1, 1
    .option pop
5:
    nop
    .option push
    .option rvc
    .pushsection __jump_table, "aw"
    .p2align 3
    .4byte  5b - .
    .4byte  6f - .
    .8byte  0
    .popsection
    li      a0, 2
    ret
6:
    mv      a1, a0
    ret
    .option pop
