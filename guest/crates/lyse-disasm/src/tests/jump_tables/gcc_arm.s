@ gcc -marm -O2 switch idioms: `ldrls pc` absolute table and `addls pc` branch table.
	.syntax unified
	.arm
	.text
	.align	2
	.global	g_ldrls
	.type	g_ldrls, %function
g_ldrls:
	cmp	r0, #4
	ldrls	pc, [pc, r0, lsl #2]
	b	LBB0_7
LJTI0_0:
	.word	LBB0_2
	.word	LBB0_3
	.word	LBB0_7
	.word	LBB0_4
	.word	LBB0_5
LBB0_2:
	mov	r0, #1
	bx	lr
LBB0_3:
	mov	r0, #2
	bx	lr
LBB0_4:
	mov	r0, #3
	bx	lr
LBB0_5:
	mov	r0, #4
	bx	lr
LBB0_7:
	mov	r0, #0
	bx	lr
	.size	g_ldrls, .-g_ldrls
	.align	2
	.global	g_addls
	.type	g_addls, %function
g_addls:
	sub	r0, r0, #20
	cmp	r0, #3
	addls	pc, pc, r0, lsl #2
	b	LBB1_6
LJTI1_0:
	b	LBB1_2
	b	LBB1_3
	b	LBB1_6
	b	LBB1_4
LBB1_2:
	mov	r0, #5
	bx	lr
LBB1_3:
	mov	r0, #6
	bx	lr
LBB1_4:
	mov	r0, #7
	bx	lr
LBB1_6:
	mov	r0, #0
	bx	lr
	.size	g_addls, .-g_addls
	.align	2
	.global	g_tail
	.type	g_tail, %function
g_tail:
	push	{r4, lr}
	mov	r4, r0
	pop	{r4, pc}
	.size	g_tail, .-g_tail
	.global	_start
	.type	_start, %function
_start:
	bx	lr
	.size	_start, .-_start
