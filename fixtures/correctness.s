// The correctness audit (-a correctness).
	.option norelax
	.text
	.globl _start
_start:
// An indirect call, then a read of t0 that nothing wrote: reported.
	ld	a5, 0(s2)
	jalr	a5
	add	a0, a0, t0
// A direct call may keep t1 alive, as -fipa-ra does: not reported.
	call	f
	add	a0, a0, t1
// t2 written before it is read: not reported.
	ld	a5, 8(s2)
	jalr	a5
	li	t2, 1
	add	a0, a0, t2
// a2 brings back no result: reported.
	ld	a5, 16(s2)
	jalr	a5
	mv	a0, a2
// A call through the GOT names its callee, which may not return: not
// reported.
.Lgot:
	auipc	t1, %pcrel_hi(slot)
	ld	t1, %pcrel_lo(.Lgot)(t1)
	jalr	t1
	add	a0, a0, t3
	ret

// sp left 16 bytes low at the return: reported.
g:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	ld	ra, 8(sp)
	ret

// s1 saved, written and not loaded again: reported.
h:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s1, 16(sp)
	li	s1, 5
	ld	ra, 24(sp)
	addi	sp, sp, 32
	ret

// Balanced through the frame pointer, after a second allocation: not
// reported.
k:
	addi	sp, sp, -32
	sd	ra, 24(sp)
	sd	s0, 16(sp)
	addi	s0, sp, 32
	addi	sp, sp, -16
	addi	sp, s0, -32
	ld	ra, 24(sp)
	ld	s0, 16(sp)
	addi	sp, sp, 32
	ret

// A call that does not return, and the next function's return after
// it: not reported.
m:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	call	stop
n:
	ret

// A trap, and the next function after it: not reported.
p:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	ebreak
	ret

f:
	ret
stop:
	j	stop

	.data
slot:	.quad	f
