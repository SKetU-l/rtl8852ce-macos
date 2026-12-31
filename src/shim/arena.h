/* SPDX-License-Identifier: GPL-2.0-only */
/* DMA memory in chunks of 256 KB, each physically contiguous; blocks are whole kilobytes inside one
 * chunk. The system below gives the chunks. */
#ifndef ARENA_H
#define ARENA_H
#include "osal.h"
#ifdef __cplusplus
extern "C" {
#endif
#define ARENA_CHUNK 0x40000ul
#define ARENA_UNIT 1024ul
#define ARENA_CHUNKS 64 /* 16 MB at most */

struct arena {
	struct arena_chunk {
		char *p;
		unsigned long long bus;
		void *os;
		unsigned int used, start;
		unsigned char map[ARENA_CHUNK / ARENA_UNIT / 8];
	} c[ARENA_CHUNKS];

	int n;
	unsigned int blocks;
	unsigned long used, peak;
};

/* the caller holds a lock; chunk_new gives page-aligned zeroed memory or 0 */
void *arena_alloc(struct arena *a, osal_size n, unsigned long long *bus,
		  void *(*chunk_new)(osal_size n, unsigned long long *bus, void **os));
int arena_free(struct arena *a, void *p,
	       osal_size n); /* 0 = that was no such block; nothing changed */
int arena_bus(const struct arena *a, const void *p, osal_size n, unsigned long long *bus);
void arena_end(struct arena *a, void (*chunk_free)(void *p, void *os));
#ifdef __cplusplus
}
#endif
#endif
