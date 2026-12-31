// SPDX-FileCopyrightText: 2026 Timothy Middelkoop
// SPDX-License-Identifier: MPL-2.0

	.section .text.start, "ax"
	.global _start, second_core
// The stacks and .bss lie after the image: below it, 0-0x80000 is Trusted Firmware-A's. Only the
// first core comes here; PSCI holds the others.
_start:	adrp	x1, __bss_start
	add	x1, x1, :lo12:__bss_start
	adrp	x2, _end
	add	x2, x2, :lo12:_end
1:	cmp	x1, x2
	b.hs	2f
	strb	wzr, [x1], #1
	b	1b
2:	adrp	x1, first_stack_top
	add	x1, x1, :lo12:first_stack_top
	mov	sp, x1
	bl	bench
3:	wfe
	b	3b

// Where CPU_ON starts another core: x0 is the value CPU_ON was given, here the top of its stack.
second_core:
	mov	sp, x0
	bl	second
	b	3b

	.bss
	.balign	16
	.skip	0x4000
first_stack_top:
	.skip	0x4000
	.global second_stack_top
second_stack_top:
