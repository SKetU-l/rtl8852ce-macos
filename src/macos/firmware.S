/* SPDX-License-Identifier: GPL-2.0-only */
/* the card's firmware, Realtek's file from linux-firmware, unchanged; make passes its path */
	.section __TEXT,__const
	.p2align 4
	.private_extern _rtw_fw
	.private_extern _rtw_fw_end
	.globl _rtw_fw
	.globl _rtw_fw_end
_rtw_fw:
	.incbin FWFILE
_rtw_fw_end:
	.byte 0
