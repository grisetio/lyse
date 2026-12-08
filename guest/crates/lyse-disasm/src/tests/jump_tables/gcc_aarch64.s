// gcc -O2, Apple clang, and rustc aarch64 switch idioms. gcc: byte table in .rodata, `adr` base, `add ..., sxtb #2`.
	.text
	.align	2
	.global	g_bytes
	.type	g_bytes, %function
g_bytes:
	cmp	w0, 6
	bhi	LBB0_9
	adrp	x1, LJTI0_0
	add	x1, x1, :lo12:LJTI0_0
	ldrb	w1, [x1,w0,uxtw]
	adr	x2, LBB0_2
	add	x1, x2, w1, sxtb #2
	br	x1
LBB0_9:
	mov	w0, 0
	ret
LBB0_2:
	mov	w0, 10
	ret
LBB0_3:
	mov	w0, 20
	ret
LBB0_4:
	mov	w0, 30
	ret
LBB0_5:
	mov	w0, 40
	ret
	.size	g_bytes, .-g_bytes
	.section	.rodata
LJTI0_0:
	.byte	(LBB0_2 - LBB0_2) / 4
	.byte	(LBB0_3 - LBB0_2) / 4
	.byte	(LBB0_9 - LBB0_2) / 4
	.byte	(LBB0_4 - LBB0_2) / 4
	.byte	(LBB0_9 - LBB0_2) / 4
	.byte	(LBB0_5 - LBB0_2) / 4
	.byte	(LBB0_3 - LBB0_2) / 4
	.text
	.align	2
	.global	g_halves
	.type	g_halves, %function
// gcc with a biased index and a halfword table.
g_halves:
	sub	w0, w0, #100
	cmp	w0, 4
	bhi	LBB1_7
	adrp	x1, LJTI1_0
	add	x1, x1, :lo12:LJTI1_0
	ldrh	w1, [x1,w0,uxtw #1]
	adr	x2, LBB1_2
	add	x1, x2, w1, sxth #2
	br	x1
LBB1_7:
	mov	w0, 0
	ret
LBB1_2:
	mov	w0, 1
	ret
LBB1_3:
	mov	w0, 2
	ret
LBB1_4:
	mov	w0, 3
	ret
	.size	g_halves, .-g_halves
	.section	.rodata
	.p2align 1
LJTI1_0:
	.2byte	(LBB1_2 - LBB1_2) / 4
	.2byte	(LBB1_3 - LBB1_2) / 4
	.2byte	(LBB1_7 - LBB1_2) / 4
	.2byte	(LBB1_4 - LBB1_2) / 4
	.2byte	(LBB1_2 - LBB1_2) / 4
	.text
	.align	2
	.global	g_hardened
	.type	g_hardened, %function
// Apple clang arm64e hardened jump table: the index is clamped with `csel` before the load.
g_hardened:
	sub	w16, w0, #0x58
	cmp	w16, #4
	b.hi	LBB2_6
	mov	w8, #1
	cmp	x16, #4
	csel	x16, x16, xzr, ls
	adrp	x17, LJTI2_0
	add	x17, x17, :lo12:LJTI2_0
	ldrsw	x16, [x17, x16, lsl #2]
Ltmp2:
	adr	x17, Ltmp2
	add	x16, x17, x16
	br	x16
LBB2_1:
	mov	w0, #7
	ret
LBB2_2:
	add	w0, w8, #8
	ret
LBB2_3:
	mov	w0, #9
	ret
LBB2_6:
	mov	w0, wzr
	ret
	.size	g_hardened, .-g_hardened
	.section	.rodata
	.p2align	2
LJTI2_0:
	.long	LBB2_1-Ltmp2
	.long	LBB2_6-Ltmp2
	.long	LBB2_2-Ltmp2
	.long	LBB2_3-Ltmp2
	.long	LBB2_2-Ltmp2
	.text
	.align	2
	.global	g_zext
	.type	g_zext, %function
// rustc: the bounds check and the table index are separate zero extensions of a `u8` argument.
g_zext:
	and	w8, w0, #0xff
	mov	w19, w0
	cmp	w8, #4
	b.hi	LBB3_9
	and	x8, x19, #0xff
	adrp	x9, LJTI3_0
	add	x9, x9, :lo12:LJTI3_0
	adr	x10, LBB3_0
	ldrb	w11, [x9, x8]
	add	x10, x10, x11, lsl #2
	br	x10
LBB3_0:
	mov	w0, #1
	ret
LBB3_1:
	mov	w0, #2
	ret
LBB3_2:
	mov	w0, #3
	ret
LBB3_9:
	mov	w0, wzr
	ret
	.size	g_zext, .-g_zext
	.section	.rodata
LJTI3_0:
	.byte	(LBB3_0 - LBB3_0) / 4
	.byte	(LBB3_1 - LBB3_0) / 4
	.byte	(LBB3_2 - LBB3_0) / 4
	.byte	(LBB3_9 - LBB3_0) / 4
	.byte	(LBB3_1 - LBB3_0) / 4
	.text
	.align	2
	.global	g_join
	.type	g_join, %function
// rustc: the index is one of two constants set on different paths, minus the smallest value.
g_join:
	mov	w20, #0x3e
	cbz	w1, LBB4_join
	mov	w20, #0x3f
LBB4_join:
	sub	x9, x20, #0x3e
	adrp	x12, LJTI4_0
	add	x12, x12, :lo12:LJTI4_0
	adr	x10, LBB4_0
	ldrh	w11, [x12, x9, lsl #1]
	add	x10, x10, x11, lsl #2
	br	x10
LBB4_0:
	mov	w0, #4
	ret
LBB4_1:
	mov	w0, #5
	ret
	.size	g_join, .-g_join
	.section	.rodata
	.p2align	1
LJTI4_0:
	.2byte	(LBB4_0 - LBB4_0) / 4
	.2byte	(LBB4_1 - LBB4_0) / 4
	.text
	.align	2
	.global	_start
	.type	_start, %function
_start:
	ret
	.size	_start, .-_start
