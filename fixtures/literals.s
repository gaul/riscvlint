// The literal report (-l). Linked, since the report resolves each load
// into a section and in a .o every section sits at 0.
	.option norelax
	.text
	.globl _start
_start:
// gp is set the way startup code sets it. f's gp-relative load is
// resolved against it.
.Lgp:
	auipc	gp, %pcrel_hi(gpbase)
	addi	gp, gp, %pcrel_lo(.Lgp)

// auipc + ld, the load directly after.
.Lk:
	auipc	a0, %pcrel_hi(k64)
	ld	a0, %pcrel_lo(.Lk)(a0)

// auipc + addi, then two loads off the one address: a pool of two.
.Lpair:
	auipc	a1, %pcrel_hi(pair)
	addi	a1, a1, %pcrel_lo(.Lpair)
	ld	a2, 0(a1)
	ld	a3, 8(a1)

// The absolute spelling reads k64 a second time.
	lui	t1, %hi(k64)
	ld	t1, %lo(k64)(t1)

// 1.0, which fli builds.
.Lone:
	auipc	a4, %pcrel_hi(one)
	fld	fa0, %pcrel_lo(.Lone)(a4)

// A vector load is counted, but its width is vl's and makes no entry.
	lla	a7, pair
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v8, (a7)

// Writable data is a variable, not a constant.
.Lvar:
	auipc	a5, %pcrel_hi(var)
	ld	a5, %pcrel_lo(.Lvar)(a5)

// A call ends the straight line, so a6 is not known after it.
	lla	a6, k64
	call	f
	ld	a6, 0(a6)
	ret
f:
	lw	t0, 4(gp)
	ret

	.section .rodata
	.p2align 3
k64:	.quad	0x123456789abcdef0
pair:	.quad	1
	.quad	0x123456789abcdef0	// k64's value again
one:	.double	1.0
	.p2align 4
gpbase:	.word	0
	.word	0x12345

	.data
var:	.quad	7
