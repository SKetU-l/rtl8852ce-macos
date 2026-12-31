// SPDX-License-Identifier: GPL-2.0-only
#include <shim.h>
#include "arena.h"
#define UNITS (ARENA_CHUNK / ARENA_UNIT)

static int bit(const struct arena_chunk *c, unsigned int i)
{
	return c->map[i / 8] >> (i % 8) & 1;
}

static void mark(struct arena_chunk *c, unsigned int i, unsigned int n, int on)
{
	for (; n; n--, i++)
		if (on)
			c->map[i / 8] |= 1 << (i % 8);
		else
			c->map[i / 8] &= ~(1 << (i % 8));
}

void *arena_alloc(struct arena *a, osal_size n, unsigned long long *bus,
		  void *(*chunk_new)(osal_size, unsigned long long *, void **))
{
	unsigned int u = (n + ARENA_UNIT - 1) / ARENA_UNIT, al = n >= 4096 ? 4 : 1;
	if (!n || n > ARENA_CHUNK)
		return NULL; /* pages where Linux gives pages */
	for (int k = 0; k <= a->n && k < ARENA_CHUNKS; k++) {
		struct arena_chunk *c = &a->c[k];
		if (k == a->n) {
			memset(c, 0, sizeof(*c));
			c->p = chunk_new(ARENA_CHUNK, &c->bus, &c->os);
			if (!c->p)
				return NULL;
			a->n++;
		}
		if (UNITS - c->used < u)
			continue;
		for (int pass = 0; pass < 2; pass++)
			for (unsigned int i = pass ? 0 : ALIGN(c->start, al);
			     i + u <= UNITS;) { /* goes on behind the last block: an address is used
						   again as late as possible */
				unsigned int j = 0;
				while (j < u && !bit(c, i + j))
					j++;
				if (j < u) {
					i = ALIGN(i + j + 1, al);
					continue;
				}
				mark(c, i, u, 1);
				c->used += u;
				c->start = i + u;
				a->blocks++;
				a->used += u * ARENA_UNIT;
				if (a->used > a->peak)
					a->peak = a->used;
				memset(c->p + i * ARENA_UNIT, 0, u * ARENA_UNIT);
				*bus = c->bus + i * ARENA_UNIT;
				return c->p + i * ARENA_UNIT;
			}
	}
	return NULL;
}

int arena_free(struct arena *a, void *p, osal_size n)
{
	unsigned int u = (n + ARENA_UNIT - 1) / ARENA_UNIT;
	for (int k = 0; k < a->n; k++) {
		struct arena_chunk *c = &a->c[k];
		unsigned long o = (char *)p - c->p;
		if ((char *)p < c->p || o >= ARENA_CHUNK)
			continue;
		if (!n || o % ARENA_UNIT || o + n > ARENA_CHUNK)
			return 0;
		for (unsigned int i = 0; i < u; i++)
			if (!bit(c, o / ARENA_UNIT + i))
				return 0;
		mark(c, o / ARENA_UNIT, u, 0);
		c->used -= u;
		a->blocks--;
		a->used -= u * ARENA_UNIT;
		return 1;
	}
	return 0;
}

int arena_bus(const struct arena *a, const void *p, osal_size n, unsigned long long *bus)
{
	for (int k = 0; k < a->n; k++) {
		const struct arena_chunk *c = &a->c[k];
		unsigned long o = (const char *)p - c->p;
		if ((const char *)p < c->p || o >= ARENA_CHUNK)
			continue;
		if (!n || n > ARENA_CHUNK - o)
			return 0;
		for (unsigned long i = o / ARENA_UNIT; i <= (o + n - 1) / ARENA_UNIT; i++)
			if (!bit(c, i))
				return 0; /* already given back */
		*bus = c->bus + o;
		return 1;
	}
	return 0;
}

void arena_end(struct arena *a, void (*chunk_free)(void *, void *))
{
	for (int k = 0; k < a->n; k++)
		chunk_free(a->c[k].p, a->c[k].os);
	memset(a, 0, sizeof(*a));
}
