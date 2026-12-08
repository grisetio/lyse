# gcc -m32 -O2 -fPIC switch: `__x86.get_pc_thunk.bx` and GOT-relative entries.
	.text
	.globl	g_thunk
	.type	g_thunk, @function
g_thunk:
	pushl	%ebx
	call	__x86.get_pc_thunk.bx
	addl	$_GLOBAL_OFFSET_TABLE_, %ebx
	movl	8(%esp), %eax
	subl	$10, %eax
	cmpl	$4, %eax
	ja	LBB0_7
	movl	LJTI0_0@GOTOFF(%ebx,%eax,4), %eax
	addl	%ebx, %eax
	notrack jmp	*%eax
LBB0_2:
	movl	$1, %eax
	popl	%ebx
	ret
LBB0_3:
	movl	$2, %eax
	popl	%ebx
	ret
LBB0_4:
	movl	$3, %eax
	popl	%ebx
	ret
LBB0_5:
	movl	$4, %eax
	popl	%ebx
	ret
LBB0_7:
	xorl	%eax, %eax
	popl	%ebx
	ret
	.size	g_thunk, .-g_thunk
	.section	.rodata
	.p2align 2
LJTI0_0:
	.long	LBB0_2@GOTOFF
	.long	LBB0_3@GOTOFF
	.long	LBB0_7@GOTOFF
	.long	LBB0_4@GOTOFF
	.long	LBB0_5@GOTOFF
	.section	.text.__x86.get_pc_thunk.bx,"axG",@progbits,__x86.get_pc_thunk.bx,comdat
	.globl	__x86.get_pc_thunk.bx
	.hidden	__x86.get_pc_thunk.bx
	.type	__x86.get_pc_thunk.bx, @function
__x86.get_pc_thunk.bx:
	movl	(%esp), %ebx
	ret
	.size	__x86.get_pc_thunk.bx, .-__x86.get_pc_thunk.bx
	.text
	.globl	_start
	.type	_start, @function
_start:
	ret
	.size	_start, .-_start
