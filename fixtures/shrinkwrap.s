// The shrink-wrap audit (-a shrinkwrap).
	.option norelax
	.text

// s1-s3 saved, then an exit on a0 == 0 that uses none of them:
// reported.
	.type	early, @function
early:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s1, 16(sp)
	sd	s2, 8(sp)
	sd	s3, 0(sp)
	beqz	a0, 1f
	mv	s1, a0
	mv	s2, a1
	mv	s3, a2
	jal	work
	add	a0, s1, s2
	add	a0, a0, s3
1:
	ld	ra, 24(sp)
	ld	s1, 16(sp)
	ld	s2, 8(sp)
	ld	s3, 0(sp)
	addi	sp, sp, 32
	ret

// The same shrink-wrapped, the exit ahead of the saves: not reported.
	.type	wrapped, @function
wrapped:
	beqz	a0, 1f
	addi	sp, sp, -16
	sd	ra, 8(sp)
	sd	s1, 0(sp)
	mv	s1, a0
	jal	work
	add	a0, a0, s1
	ld	ra, 8(sp)
	ld	s1, 0(sp)
	addi	sp, sp, 16
1:
	ret

// s1 saved ahead of the exit and s2 after it, as separate
// shrink-wrapping places them: reported for s1 alone.
	.type	separate, @function
separate:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s1, 16(sp)
	beqz	a0, 1f
	sd	s2, 8(sp)
	mv	s1, a0
	mv	s2, a1
	jal	work
	add	a0, s1, s2
	ld	s2, 8(sp)
1:
	ld	ra, 24(sp)
	ld	s1, 16(sp)
	addi	sp, sp, 32
	ret

// Saved and restored through the frame pointer: reported.
	.type	framed, @function
framed:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s0, 16(sp)
	addi	s0, sp, 32
	sd	s1, -24(s0)
	beqz	a0, 1f
	mv	s1, a0
	jal	work
	add	a0, a0, s1
1:
	ld	s1, -24(s0)
	ld	ra, 24(sp)
	ld	s0, 16(sp)
	addi	sp, sp, 32
	ret

// The exit calls a function that does not return, and the return
// after the call belongs to code no symbol starts: not reported.
	.type	fatal, @function
fatal:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	sd	s1, 0(sp)
	beqz	a0, 1f
	mv	s1, a0
	jal	work
	add	a0, a0, s1
	ld	ra, 8(sp)
	ld	s1, 0(sp)
	addi	sp, sp, 16
	ret
1:
	jal	stop
unnamed:
	ret

// A context switch, which stores the callee-saved registers and loads
// another sp: not reported.
	.type	switch, @function
switch:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s1, 16(sp)
	sd	s2, 8(sp)
	sd	sp, 0(a0)
	ld	sp, 0(a1)
	beqz	a2, 1f
	li	a0, 1
1:
	ld	ra, 24(sp)
	ld	s1, 16(sp)
	ld	s2, 8(sp)
	addi	sp, sp, 32
	ret

// Entered past its start by a jump from another function, whose saves
// the exit then restores: not reported.
	.type	shared, @function
shared:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	sd	s1, 0(sp)
	beqz	a0, .Lshared_exit
	mv	s1, a0
	jal	work
	add	a0, a0, s1
.Lshared_exit:
	ld	ra, 8(sp)
	ld	s1, 0(sp)
	addi	sp, sp, 16
	ret
	.type	entrant, @function
entrant:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	sd	s1, 0(sp)
	j	.Lshared_exit

	.type	work, @function
work:
	ret
	.type	stop, @function
stop:
	j	stop
