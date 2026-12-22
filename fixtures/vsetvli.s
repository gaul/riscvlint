// The vector configuration checks: a vsetvli that sets what every path
// already left, and one a loop runs to set what its last iteration left.
	.text

// In force across a join: reported.
	.globl	join
	.type	join, @function
join:
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v8, (a1)
	beqz	a2, 1f
	li	a3, 1
	amoadd.w.aqrl	zero, a3, (a2)
1:	vsetivli	zero, 2, e64, m1, ta, ma
	vse64.v	v8, (a0)
	ret

// One path changes the vtype: not reported.
	.globl	differs
	.type	differs, @function
differs:
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v8, (a1)
	beqz	a2, 1f
	vsetivli	zero, 4, e32, m1, ta, ma
	vadd.vv	v9, v9, v9
1:	vsetivli	zero, 2, e64, m1, ta, ma
	vse64.v	v8, (a0)
	ret

// The AVL register is written between: not reported.
	.globl	avl_written
	.type	avl_written, @function
avl_written:
	vsetvli	zero, a2, e32, m1, ta, ma
	vle32.v	v8, (a1)
	addi	a2, a2, -1
	vsetvli	zero, a2, e32, m1, ta, ma
	vse32.v	v8, (a0)
	ret

// a3 holds vl, which as AVL gives vl back: reported.
	.globl	avl_vl
	.type	avl_vl, @function
avl_vl:
	vsetvli	a3, a2, e32, m1, ta, ma
	vle32.v	v8, (a1)
	vsetvli	zero, a3, e32, m1, ta, ma
	vse32.v	v8, (a0)
	ret

// A call leaves vl and vtype undefined: not reported.
	.globl	after_call
	.type	after_call, @function
after_call:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v8, (a1)
	call	ext
	vsetivli	zero, 2, e64, m1, ta, ma
	vse64.v	v8, (a0)
	ld	ra, 8(sp)
	addi	sp, sp, 16
	ret

// A fault-only-first load may shorten vl: not reported.
	.globl	fault_first
	.type	fault_first, @function
fault_first:
	vsetvli	zero, a2, e8, m1, ta, ma
	vle8ff.v	v8, (a1)
	vsetvli	zero, a2, e8, m1, ta, ma
	vse8.v	v8, (a0)
	ret

// The vl-keeping form with the vtype in force: reported.
	.globl	keep
	.type	keep, @function
keep:
	vsetvli	zero, a2, e32, m1, ta, ma
	vle32.v	v8, (a1)
	vsetvli	zero, zero, e32, m1, ta, ma
	vse32.v	v8, (a0)
	ret

// The same configuration, but vl is written to a register: not
// reported, since something may read it.
	.globl	rd_written
	.type	rd_written, @function
rd_written:
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v8, (a1)
	vsetivli	a0, 2, e64, m1, ta, ma
	vse64.v	v8, (a1)
	ret

// Each iteration sets what the last one left, and nothing after the
// loop reads it: reported, as loop-invariant.
	.globl	invariant
	.type	invariant, @function
invariant:
	vsetivli	zero, 2, e64, m1, ta, ma
	vse64.v	v10, (a3)
1:	vsetivli	zero, 16, e8, m1, ta, ma
	vle8.v	v9, (a1)
	vse8.v	v9, (a0)
	addi	a1, a1, 16
	addi	a0, a0, 16
	addi	a2, a2, -1
	bnez	a2, 1b
	ret

// Strip-mined: the AVL shrinks each iteration, so the vsetvli is
// needed: not reported.
	.globl	stripmine
	.type	stripmine, @function
stripmine:
1:	vsetvli	a3, a2, e8, m1, ta, ma
	vle8.v	v8, (a1)
	vse8.v	v8, (a0)
	add	a1, a1, a3
	add	a0, a0, a3
	sub	a2, a2, a3
	bnez	a2, 1b
	ret

// Loop-invariant, but the loop can leave before its vsetvli to code
// that reads the configuration from before it: not reported, since
// setting it on entry would change what that code sees.
	.globl	exit_live
	.type	exit_live, @function
exit_live:
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v10, (a3)
1:	beqz	a2, 2f
	vsetivli	zero, 16, e8, m1, ta, ma
	vle8.v	v9, (a1)
	vse8.v	v9, (a0)
	addi	a1, a1, 16
	addi	a2, a2, -1
	j	1b
2:	vse64.v	v10, (a4)
	ret

// Loop-invariant, but a vector store runs before it, under the entry
// configuration on the first iteration: not reported, since setting it
// on entry would change what that store writes.
	.globl	used_before
	.type	used_before, @function
used_before:
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v8, (a3)
1:	vse8.v	v8, (a0)
	vsetivli	zero, 16, e8, m1, ta, ma
	addi	a0, a0, 16
	addi	a2, a2, -1
	bnez	a2, 1b
	ret

// A trap ends the path: what follows it is entered from elsewhere, here
// a function whose symbol a stripped binary would not have. Not
// reported.
	.globl	trap
	.type	trap, @function
trap:
	vsetivli	zero, 2, e64, m1, ta, ma
	vle64.v	v8, (a1)
	beqz	a0, 1f
	vse64.v	v8, (a2)
	ret
1:	unimp
	vsetivli	zero, 2, e64, m1, ta, ma
	vse64.v	v8, (a2)
	ret
