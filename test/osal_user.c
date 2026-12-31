// SPDX-License-Identifier: GPL-2.0-only
/* osal.h for user space: threads and locks from POSIX, DMA memory from malloc with invented bus
 * addresses, the card from test/mock.c. */
#include <execinfo.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include "../src/shim/osal.h"
#include "user.h"
#define DIE(...)                                       \
	do {                                           \
		fprintf(stderr, "osal: " __VA_ARGS__); \
		fputc('\n', stderr);                   \
		abort();                               \
	} while (0)
int osal_quiet;
long osal_live, osal_dma_live, osal_warnings;
int osal_fail_after = -1; /* >= 0: that many allocations still work, then one fails */
char osal_logbuf[1 << 20];
static size_t loglen;
static pthread_mutex_t logm = PTHREAD_MUTEX_INITIALIZER;

static int failnow(void)
{
	return osal_fail_after >= 0 &&
	       __atomic_fetch_sub(&osal_fail_after, 1, __ATOMIC_SEQ_CST) == 0;
}

struct mem {
	struct mem *next;
	void *p, *who[8];
	int depth;
	osal_size n;
};
static struct mem *mems[4096];
static pthread_mutex_t memm = PTHREAD_MUTEX_INITIALIZER; /* who asked for what is still there */
#define MEMQ(p) &mems[((unsigned long)(p) >> 4) % 4096]

void *osal_alloc(osal_size n)
{
	if (failnow())
		return NULL;
	void *p = calloc(1, n ? n : 1);
	struct mem *m = malloc(sizeof(*m)), **q = MEMQ(p);
	m->p = p;
	m->n = n;
	m->depth = backtrace(m->who, 8);
	pthread_mutex_lock(&memm);
	m->next = *q;
	*q = m;
	osal_live++;
	pthread_mutex_unlock(&memm);
	return p;
}

void user_mem_mark(int show) /* 0: forget what is there now; 1: print what came since */
{
	pthread_mutex_lock(&memm);
	for (int i = 0; i < 4096; i++)
		for (struct mem *m = mems[i]; m; m = m->next)
			if (!show)
				m->depth = 0;
			else if (m->depth) {
				printf("left over: %lu bytes\n", (unsigned long)m->n);
				fflush(stdout);
				backtrace_symbols_fd(m->who, m->depth, 1);
				m->depth = 0;
			}
	pthread_mutex_unlock(&memm);
}

void osal_free(void *p)
{
	if (!p)
		return;
	pthread_mutex_lock(&memm);
	struct mem **q = MEMQ(p), *m;
	while ((m = *q) && m->p != p)
		q = &m->next;
	if (!m)
		DIE("free of %p: not a block", p);
	*q = m->next;
	osal_live--;
	pthread_mutex_unlock(&memm);
	free(m);
	free(p);
}

void osal_log(const char *l)
{
	pthread_mutex_lock(&logm);
	if (!osal_quiet)
		printf("    %s\n", l);
	if (strstr(l, "WARNING:") || strstr(l, "BUG:"))
		osal_warnings++;
	size_t n = strlen(l);
	if (loglen + n + 2 < sizeof(osal_logbuf)) {
		memcpy(osal_logbuf + loglen, l, n);
		loglen += n;
		osal_logbuf[loglen++] = '\n';
		osal_logbuf[loglen] = 0;
	}
	pthread_mutex_unlock(&logm);
}

void user_log_clear(void)
{
	pthread_mutex_lock(&logm);
	loglen = 0;
	osal_logbuf[0] = 0;
	osal_warnings = 0;
	pthread_mutex_unlock(&logm);
}

unsigned long long osal_ns(void)
{
	return clock_gettime_nsec_np(CLOCK_UPTIME_RAW);
}

void osal_sleep_us(unsigned long long us)
{
	if (!us)
		sched_yield();
	else {
		struct timespec t = {us / 1000000, us % 1000000 * 1000};
		nanosleep(&t, NULL);
	}
}

void osal_delay_us(unsigned int us)
{
	unsigned long long e = osal_ns() + us * 1000ull;
	while (osal_ns() < e)
		;
}

void osal_random(void *p, osal_size n)
{
	arc4random_buf(p, n);
}

struct osal_mutex {
	pthread_mutex_t m;
	pthread_t owner;
	int depth;
};

osal_mutex *osal_mutex_new(void)
{
	osal_mutex *m = calloc(1, sizeof(*m));
	pthread_mutexattr_t a;
	pthread_mutexattr_init(&a);
	pthread_mutexattr_settype(&a, PTHREAD_MUTEX_RECURSIVE);
	pthread_mutex_init(&m->m, &a);
	return m;
}

void osal_mutex_free(osal_mutex *m)
{
	if (m->depth)
		DIE("mutex freed while it is held");
	pthread_mutex_destroy(&m->m);
	free(m);
}

void osal_mutex_lock(osal_mutex *m)
{
	pthread_mutex_lock(&m->m);
	m->owner = pthread_self();
	m->depth++;
}

int osal_mutex_trylock(osal_mutex *m)
{
	if (pthread_mutex_trylock(&m->m))
		return 0;
	m->owner = pthread_self();
	m->depth++;
	return 1;
}

void osal_mutex_unlock(osal_mutex *m)
{
	if (!osal_mutex_held(m))
		DIE("mutex unlocked by a thread that does not hold it");
	m->depth--;
	pthread_mutex_unlock(&m->m);
}

int osal_mutex_held(osal_mutex *m)
{
	return m->depth && pthread_equal(m->owner, pthread_self());
}

/* spin words: errorcheck mutexes, so that a double lock (a deadlock in the kernel) is found here */
struct spin {
	pthread_mutex_t m;
	struct spin *next;
};
static struct spin *spins;
static pthread_mutex_t spinm = PTHREAD_MUTEX_INITIALIZER;

static struct spin *spin(void *volatile *l)
{
	struct spin *s = __atomic_load_n(l, __ATOMIC_ACQUIRE);
	if (s)
		return s;
	pthread_mutex_lock(&spinm);
	s = *l;
	if (!s) {
		s = calloc(1, sizeof(*s));
		pthread_mutexattr_t a;
		pthread_mutexattr_init(&a);
		pthread_mutexattr_settype(&a, PTHREAD_MUTEX_ERRORCHECK);
		pthread_mutex_init(&s->m, &a);
		s->next = spins;
		spins = s;
		__atomic_store_n(l, (void *)s, __ATOMIC_RELEASE);
	}
	pthread_mutex_unlock(&spinm);
	return s;
}

void osal_spin_lock(void *volatile *l)
{
	int e = pthread_mutex_lock(&spin(l)->m);
	if (e)
		DIE("spin lock taken twice by one thread (%d)", e);
}

int osal_spin_trylock(void *volatile *l)
{
	return !pthread_mutex_trylock(&spin(l)->m);
}

void osal_spin_unlock(void *volatile *l)
{
	int e = pthread_mutex_unlock(&spin(l)->m);
	if (e)
		DIE("spin unlock by a thread that does not hold it");
}

void osal_spin_drain(void)
{
	while (spins) {
		struct spin *s = spins;
		spins = s->next;
		pthread_mutex_destroy(&s->m);
		free(s);
	}
}

struct osal_event {
	pthread_mutex_t m;
	pthread_cond_t c;
	int n;
};

osal_event *osal_event_new(void)
{
	osal_event *e = calloc(1, sizeof(*e));
	pthread_mutex_init(&e->m, NULL);
	pthread_cond_init(&e->c, NULL);
	return e;
}

void osal_event_free(osal_event *e)
{
	pthread_mutex_destroy(&e->m);
	pthread_cond_destroy(&e->c);
	free(e);
}

void osal_event_post(osal_event *e)
{
	pthread_mutex_lock(&e->m);
	e->n++;
	pthread_cond_signal(&e->c);
	pthread_mutex_unlock(&e->m);
}

int osal_event_wait(osal_event *e, long long us)
{
	int r = 1;
	unsigned long long end = osal_ns() + (us > 0 ? us : 0) * 1000ull;
	pthread_mutex_lock(&e->m);
	while (!e->n) {
		if (us < 0) {
			pthread_cond_wait(&e->c, &e->m);
			continue;
		}
		unsigned long long now = osal_ns();
		if (now >= end) {
			r = 0;
			break;
		}
		struct timespec t = {(end - now) / 1000000000, (end - now) % 1000000000};
		pthread_cond_timedwait_relative_np(&e->c, &e->m, &t);
	}
	if (r)
		e->n--;
	pthread_mutex_unlock(&e->m);
	return r;
}

struct osal_thread {
	char *stack;
	pthread_t t;
	void (*fn)(void *);
	void *arg;
	char name[32];
};

static void *tmain(void *x)
{
	osal_thread *t = x;
	pthread_setname_np(t->name);
	t->fn(t->arg);
	return NULL;
}

/* every thread on a painted stack: how deep it went is known when it ends (make B=build/stack
 * UF=-g: as in the kernel, without the sanitizers) */
#define STACK 0x100000

struct {
	char name[32];
	long most;
} user_stacks[8];

osal_thread *osal_thread_start(void (*fn)(void *), void *arg, const char *name)
{
	osal_thread *t = calloc(1, sizeof(*t));
	pthread_attr_t a;
	t->fn = fn;
	t->arg = arg;
	strlcpy(t->name, name, sizeof(t->name));
	t->stack = mmap(NULL, STACK, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
	memset(t->stack, 0xa5, STACK);
	pthread_attr_init(&a);
	pthread_attr_setstack(&a, t->stack, STACK);
	int r = pthread_create(&t->t, &a, tmain, t);
	pthread_attr_destroy(&a);
	if (r) {
		munmap(t->stack, STACK);
		free(t);
		return NULL;
	}
	return t;
}

void osal_thread_join(osal_thread *t)
{
	pthread_join(t->t, NULL);
	long n = 0;
	while (n < STACK && t->stack[n] == (char)0xa5)
		n++;
	n = STACK - n;
	for (int i = 0; i < 8; i++)
		if (!user_stacks[i].name[0] || !strcmp(user_stacks[i].name, t->name)) {
			strlcpy(user_stacks[i].name, t->name, 32);
			if (n > user_stacks[i].most)
				user_stacks[i].most = n;
			break;
		}
	munmap(t->stack, STACK);
	free(t);
}

void user_stack_report(void)
{
	for (int i = 0; i < 8 && user_stacks[i].name[0]; i++)
		printf("stack of %s: %ld bytes at most\n", user_stacks[i].name,
		       user_stacks[i].most);
}

unsigned long osal_thread_id(void)
{
	return (unsigned long)pthread_self();
}

/* DMA: every block is a malloc of its own (so the address sanitizer sees overruns), with a bus
 * address that is never used twice */
struct blk {
	void *who[8];
	int depth;
	char *p;
	osal_size n;
	unsigned long long bus;
	struct blk *next;
};
static struct blk *blks;
static pthread_mutex_t blkm = PTHREAD_MUTEX_INITIALIZER;
static unsigned long long nextbus = 0x40000000;

void *osal_dma_alloc(osal_size n, unsigned long long *bus)
{
	struct blk *b;
	void *p;
	if (failnow())
		return NULL;
	if (posix_memalign(&p, n >= 4096 ? 4096 : 64, n))
		return NULL;
	memset(p, 0, n);
	b = calloc(1, sizeof(*b));
	b->p = p;
	b->n = n;
	b->depth = backtrace(b->who, 8);
	pthread_mutex_lock(&blkm);
	b->bus = nextbus;
	nextbus += (n + 0x1fff) & ~0xfffull;
	if (nextbus > 0xf0000000)
		nextbus = 0x40000000;
	b->next = blks;
	blks = b;
	osal_dma_live++;
	pthread_mutex_unlock(&blkm);
	*bus = b->bus;
	return p;
}

void user_dma_left(int max)
{
	for (struct blk *b = blks; b && max--; b = b->next) {
		printf("left over: %lu bytes, begins with", (unsigned long)b->n);
		for (int i = 64; i < 96 && i < (int)b->n; i++)
			printf(" %02x", (unsigned char)b->p[i]);
		printf("\n");
		fflush(stdout);
		backtrace_symbols_fd(b->who, b->depth, 1);
	}
} /* newest first */

void osal_dma_free(void *p, osal_size n)
{
	pthread_mutex_lock(&blkm);
	struct blk **q = &blks, *b;
	while ((b = *q) && b->p != p)
		q = &b->next;
	if (!b || b->n != n)
		DIE("DMA free of %p, %lu: not a block (%lu)", p, n, b ? b->n : 0);
	*q = b->next;
	osal_dma_live--;
	pthread_mutex_unlock(&blkm);
	free(p);
	free(b);
}

int osal_dma_bus(const void *p, osal_size n, unsigned long long *bus)
{
	int r = 0;
	pthread_mutex_lock(&blkm);
	for (struct blk *b = blks; b; b = b->next)
		if ((char *)p >= b->p && (char *)p + n <= b->p + b->n) {
			*bus = b->bus + ((char *)p - b->p);
			r = 1;
			break;
		}
	pthread_mutex_unlock(&blkm);
	return r;
}

void *user_bus(unsigned long long bus, unsigned long n)
{
	void *r = NULL;
	pthread_mutex_lock(&blkm);
	for (struct blk *b = blks; b; b = b->next)
		if (bus >= b->bus && bus + n <= b->bus + b->n) {
			r = b->p + (bus - b->bus);
			break;
		}
	pthread_mutex_unlock(&blkm);
	return r;
}

/* the card */
int user_master, user_enabled;
static void (*volatile irqf)(void *);
static void *volatile irqa;

unsigned int osal_pci_cfg_read(void *d, int r, int s)
{
	return mock_cfg_read(r, s);
}

void osal_pci_cfg_write(void *d, int r, int s, unsigned int v)
{
	mock_cfg_write(r, s, v);
}

int osal_pci_find_cap(void *d, int id)
{
	return id == 0x10 ? 0x70 : id == 5 ? 0x50 : id == 1 ? 0x40 : 0;
}

int osal_pci_find_ext_cap(void *d, int id)
{
	return id == 0x1e ? 0x160 : 0;
}

void *osal_pci_map(void *d, osal_size *len)
{
	static char *a;
	if (!a)
		a = mmap(NULL, MOCK_BAR, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0);
	*len = MOCK_BAR;
	return a;
} /* a direct access crashes: everything must go through osal */

static osal_size blen;

static unsigned long off(const volatile void *a, int s)
{
	unsigned long o = (char *)a - (char *)osal_pci_map(NULL, &blen);
	if (o + s > MOCK_BAR)
		DIE("access outside the card: %#lx", o);
	if (o & (s - 1))
		DIE("unaligned access %#lx, %d", o, s);
	if (!user_enabled)
		DIE("access while the card is switched off");
	return o;
}

void osal_pci_unmap(void *d, void *b) {}

int osal_pci_enable(void *d, int on)
{
	user_enabled = on;
	return 1;
}

void osal_pci_master(void *d, int on)
{
	if (on && mock.powered) {
		mock.fw_bad++;
		osal_log("BUG: memory opened for a card that is still on");
	}
	user_master = on;
}

int osal_pci_irq(void *d, void (*fn)(void *), void *arg)
{
	irqa = arg;
	irqf = fn;
	return 1;
}

void user_irq(void)
{
	void (*f)(void *) = irqf;
	if (f)
		f(irqa);
}

unsigned char osal_read8(const volatile void *a)
{
	return mock_read(off(a, 1), 1);
}

unsigned short osal_read16(const volatile void *a)
{
	return mock_read(off(a, 2), 2);
}

unsigned int osal_read32(const volatile void *a)
{
	return mock_read(off(a, 4), 4);
}

void osal_write8(volatile void *a, unsigned char v)
{
	mock_write(off(a, 1), 1, v);
}

void osal_write16(volatile void *a, unsigned short v)
{
	mock_write(off(a, 2), 2, v);
}

void osal_write32(volatile void *a, unsigned int v)
{
	mock_write(off(a, 4), 4, v);
}

const char *user_fw_path;
int user_no_fw;
static void *fw;
static osal_size fwn;

const void *osal_firmware(const char *name, osal_size *len)
{
	if (user_no_fw || !strstr(name, "rtw8852c_fw-2.bin"))
		return NULL;
	if (!fw) {
		int f = open(user_fw_path, O_RDONLY);
		struct stat st;
		if (f < 0 || fstat(f, &st))
			return NULL;
		fwn = st.st_size;
		fw = malloc(fwn);
		if (read(f, fw, fwn) != (ssize_t)fwn)
			DIE("firmware");
		close(f);
	}
	*len = fwn;
	return fw;
}

void *user_alloc(unsigned long n)
{
	return calloc(1, n ? n : 1);
}

void user_free(void *p)
{
	free(p);
}

__attribute__((constructor)) static void lines(void)
{
	setvbuf(stdout, NULL, _IOLBF, 0);
} /* what was printed is there when it crashes or is stopped */
