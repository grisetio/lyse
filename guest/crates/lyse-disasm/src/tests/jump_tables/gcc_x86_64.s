# gcc -O2 -fPIC and MSVC x64 switch idioms (hand-written after their output).
	.text
	.globl	g_notrack
	.type	g_notrack, @function
# gcc -fcf-protection: relative table in .rodata, `notrack jmp`.
g_notrack:
	endbr64
	cmpl	$5, %edi
	ja	LBB0_8
	leaq	LJTI0_0(%rip), %rdx
	movl	%edi, %edi
	movslq	(%rdx,%rdi,4), %rax
	addq	%rdx, %rax
	notrack jmp	*%rax
LBB0_2:
	movl	$11, %eax
	ret
LBB0_3:
	movl	$22, %eax
	ret
LBB0_4:
	movl	$33, %eax
	ret
LBB0_5:
	movl	$44, %eax
	ret
LBB0_6:
	movl	$55, %eax
	ret
LBB0_8:
	xorl	%eax, %eax
	ret
	.size	g_notrack, .-g_notrack
	.section	.rodata
	.p2align 2
LJTI0_0:
	.long	LBB0_2-LJTI0_0
	.long	LBB0_8-LJTI0_0
	.long	LBB0_3-LJTI0_0
	.long	LBB0_4-LJTI0_0
	.long	LBB0_5-LJTI0_0
	.long	LBB0_6-LJTI0_0
	.text
	.p2align 4
	.globl	g_imagebase
	.type	g_imagebase, @function
# MSVC x64: `__ImageBase`-relative entries, table placed in .text after the function.
g_imagebase:
	sub	$40, %rsp
	sub	$3, %ecx
	cmp	$4, %ecx
	ja	LBB1_7
	movslq	%ecx, %rax
	leaq	__ImageBase(%rip), %rdx
	movl	LJTI1_0-0x400000(%rdx,%rax,4), %ecx
	addq	%rdx, %rcx
	jmp	*%rcx
LBB1_2:
	movl	$1, %eax
	add	$40, %rsp
	ret
LBB1_3:
	movl	$2, %eax
	add	$40, %rsp
	ret
LBB1_4:
	movl	$3, %eax
	add	$40, %rsp
	ret
LBB1_5:
	movl	$4, %eax
	add	$40, %rsp
	ret
LBB1_7:
	xorl	%eax, %eax
	add	$40, %rsp
	ret
	.p2align 2
LJTI1_0:
	.long	LBB1_2-0x400000
	.long	LBB1_3-0x400000
	.long	LBB1_7-0x400000
	.long	LBB1_4-0x400000
	.long	LBB1_5-0x400000
	.size	g_imagebase, .-g_imagebase
	.p2align 4
	.globl	g_joined
	.type	g_joined, @function
# The dispatch block has a second predecessor that sets a constant index.
g_joined:
	movl	%edi, %eax
	testl	%esi, %esi
	jne	LBB2_7
	movl	$2, %eax
	jmp	LBB2_8
LBB2_7:
	cmpl	$3, %eax
	ja	LBB2_9
LBB2_8:
	leaq	LJTI2_0(%rip), %rcx
	movslq	(%rcx,%rax,4), %rax
	addq	%rcx, %rax
	jmp	*%rax
LBB2_1:
	movl	$5, %eax
	ret
LBB2_2:
	movl	$6, %eax
	ret
LBB2_3:
	movl	$7, %eax
	ret
LBB2_9:
	xorl	%eax, %eax
	ret
	.size	g_joined, .-g_joined
	.section	.rodata
	.p2align 2
LJTI2_0:
	.long	LBB2_1-LJTI2_0
	.long	LBB2_2-LJTI2_0
	.long	LBB2_3-LJTI2_0
	.long	LBB2_1-LJTI2_0
	.text
	.p2align 4
	.globl	g_after
	.type	g_after, @function
g_after:
	leal	1(%rdi), %eax
	ret
	.size	g_after, .-g_after
	.globl	_start
	.type	_start, @function
_start:
	ret
	.size	_start, .-_start
