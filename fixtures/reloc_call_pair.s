// Integration fixture for the relocations a relocatable object carries
// on its call pairs. R_RISCV_CALL_PLT sits on the auipc but patches the
// jalr after it too, so neither word's immediate is known until link:
// the jalr's 0 offset is a placeholder, not a c.jalr or c.jr waiting to
// happen. A kernel module's calls all look like this.
//
// `.option norvc` keeps the unrelocated jalr four bytes.

    .option norvc
    .text
    .globl  _start
    .p2align 1
_start:

    // 1) Not reported: `call` is auipc ra + jalr ra, 0(ra), both relocated.
    call    elsewhere

    // 2) Not reported: `tail` is auipc t1 + jr 0(t1), both relocated.
    tail    elsewhere

    // 3) Reported: nothing relocates this jalr, so it compresses.
    jalr    ra, 0(a0)
    ret
