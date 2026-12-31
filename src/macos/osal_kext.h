/* SPDX-License-Identifier: GPL-2.0-only */
/* between osal_kext.cpp (macOS under the Linux layer) and Native.cpp (the IOKit classes) */
#ifndef OSAL_KEXT_H
#define OSAL_KEXT_H
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <IOKit/IOWorkLoop.h>
#include <IOKit/pci/IOPCIDevice.h>
#include "../shim/osal.h"
#define KLOG_SIZE 0x100000
bool kosal_init(void); /* locks and the log buffer; touches no hardware */
void kosal_exit(void);
void kosal_session(IOService *owner, IOPCIDevice *dev);
/* after the last use of the card: 1 = it is quiet and all DMA memory is given back; 0 = it may
 * still write, so the memory stays allocated for ever */
int kosal_session_end(void);
int kosal_card_begin(
	IOService *me, IOPCIDevice *card, int what,
	volatile int *spoiled); /* open, check, wake up; 0 or an error, then nothing is left open */
int kosal_card_end(IOService *me, IOPCIDevice *card, int what, int r,
		   volatile int *spoiled); /* returns r; spoiled = 1: it may still write, no further
					      use in this start */
void klog(const char *f, ...) __printflike(1, 2);
size_t
klog_get(char *to, size_t n,
	 size_t from = 0); /* text from there on, at most n bytes; to == 0: only the length */
void klog_clear(void);
extern int kosal_trace; /* 1 = every write to the card goes into the log */
extern volatile SInt64 kosal_live; /* memory blocks in use */
#endif
