# The linkage census, -k: what a shared library's link left indirect.
# own and own_data are global and so preemptible, which is what sends
# the library's own call through the PLT and its own address through
# the GOT; hidden is neither, and its GOT slot is one no symbol names.
# bound is exported and protected: the link binds it, so its slot names
# no symbol either, and holds the address of one.

	.option	pic
	.text
	.globl	own
	.type	own, @function
own:
	ret
	.size	own, .-own

	.globl	caller
	.type	caller, @function
caller:
	addi	sp, sp, -16
	sd	ra, 8(sp)
	call	own@plt			# the PLT, to a function defined here
	call	own@plt
	call	ext@plt			# the PLT, to a function defined elsewhere
	la	a0, own_data		# the GOT, a symbol defined here
	la	a1, ext_data		# the GOT, a symbol defined elsewhere
	la	a2, __stack_chk_guard	# and the stack guard
	la	a3, hidden		# the GOT, an address no symbol names
	la	a6, bound		# the GOT, a symbol the link bound
	la.tls.ie a4, tvar		# the GOT, a thread-local offset
	# A pair the compiler's scheduler split is one load all the same.
1:	auipc	a5, %got_pcrel_hi(own_data)
	add	a0, a0, a1
	ld	a5, %pcrel_lo(1b)(a5)
	# But not once the register is written between the two.
2:	auipc	a5, %got_pcrel_hi(own_data)
	li	a5, 0
	ld	a5, %pcrel_lo(2b)(a5)
	call	local			# a direct call the PLT has no part in
	ld	ra, 8(sp)
	addi	sp, sp, 16
	tail	ext@plt			# a tail call through the PLT

	.type	local, @function
local:
	ret
	.size	local, .-local

	.data
	.globl	own_data
	.type	own_data, @object
own_data:
	.quad	1
	.size	own_data, .-own_data
	.globl	bound
	.protected bound
	.type	bound, @object
bound:
	.quad	3
	.size	bound, .-bound
	.type	hidden, @object
hidden:
	.quad	2
	.size	hidden, .-hidden

	.section .tbss,"awT",@nobits
	.globl	tvar
	.type	tvar, @object
tvar:
	.zero	8
	.size	tvar, .-tvar
