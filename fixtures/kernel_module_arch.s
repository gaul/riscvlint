// A kernel module, which carries no arch attributes: the .flags sidecar
// keeps the assembler from writing them, as Kbuild does, and .modinfo is
// what marks the object as a module. The kernel's baseline is rv64imac,
// so the Zba and Zbb pairs go unreported and the C forms are reported.
//
// `.option norvc` keeps every instruction four bytes.

    .option norvc
    .text
    .globl  _start
    .p2align 1
_start:
    // 1) Not reported: sh2add under Zba. The add is reported as c.add.
    slli    s0, t2, 2
    add     s0, s0, t2

    // 2) Not reported: zext.h under Zbb.
    slli    t0, t1, 48
    srli    t0, t0, 48

    // 3) Reported: c.addi and c.jr.
    addi    s0, s0, 1
    ret

    .section .modinfo, "a"
    .asciz  "license=GPL"
