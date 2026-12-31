# SPDX-License-Identifier: GPL-2.0-only
# Placed in an unused part of bluetoothd, in front of the function that sends a command to the
# radio: before each start of a low-energy scan (0xab, 0xd7) it sends "set random address" (0xa5),
# which this radio needs and macOS leaves out. After RealtekBluetoothCompat (tanner02).
#
# places.py puts the function's own first 18 bytes at Loriginal, then a jump back behind them.
.text
	cmpl	$0xab, %edi
	je	1f
	cmpl	$0xd7, %edi
	jne	Loriginal
1:	pushq	%rax
	pushq	%rdi
	pushq	%rsi
	pushq	%rdx
	pushq	%rcx
	pushq	%r8
	pushq	%r9
	pushq	%r10
	pushq	%r11
	subq	$128, %rsp
	movdqu	%xmm0, 0(%rsp)
	movdqu	%xmm1, 16(%rsp)
	movdqu	%xmm2, 32(%rsp)
	movdqu	%xmm3, 48(%rsp)
	movdqu	%xmm4, 64(%rsp)
	movdqu	%xmm5, 80(%rsp)
	movdqu	%xmm6, 96(%rsp)
	movdqu	%xmm7, 112(%rsp)
	movl	$0xa5, %edi
	xorl	%esi, %esi
	leaq	Laddress(%rip), %rdx
	xorl	%eax, %eax
	callq	Loriginal
	movdqu	0(%rsp), %xmm0
	movdqu	16(%rsp), %xmm1
	movdqu	32(%rsp), %xmm2
	movdqu	48(%rsp), %xmm3
	movdqu	64(%rsp), %xmm4
	movdqu	80(%rsp), %xmm5
	movdqu	96(%rsp), %xmm6
	movdqu	112(%rsp), %xmm7
	addq	$128, %rsp
	popq	%r11
	popq	%r10
	popq	%r9
	popq	%r8
	popq	%rcx
	popq	%rdx
	popq	%rsi
	popq	%rdi
	popq	%rax
Loriginal:
	.space	23, 0xcc	# 18 bytes of the function, 5 of the jump
Laddress:
	.space	6		# filled in by realtek.hpp
