// SPDX-License-Identifier: GPL-2.0-only
/* osal.h for the macOS kernel. */
#include "osal_kext.h"
#include "../shim/arena.h"
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOInterruptEventSource.h>
#include <libkern/OSAtomic.h>
#include <sys/random.h>
#include <kern/thread.h>
#include <kern/clock.h>
#include <stdarg.h>
#include <sys/errno.h>

/* strnstr is not exported to kexts by name of a public interface: macOS's linker refuses it */
static bool has(const char *l, size_t n, const char *w)
{
	size_t k = strlen(w);
	for (size_t i = 0; i + k <= n && l[i]; i++)
		if (!strncmp(l + i, w, k))
			return true;
	return false;
}
#ifndef FAKEKERN
extern "C" int vsnprintf(char *, size_t, const char *, va_list);
#endif
extern "C" const unsigned char rtw_fw[], rtw_fw_end[];

static IOLock *mainlock, *loglock, *dmalock;
int kosal_trace;
volatile SInt64 kosal_live;

static uint64_t deadline(uint64_t us)
{
	uint64_t d, a;
	clock_get_uptime(&a);
	nanoseconds_to_absolutetime(us * 1000, &d);
	return a + d;
}

/* memory: the size stands in front of every block */
struct head {
	size_t n;
	uint32_t magic, pad;
};

#define MAGIC 0x89522c85u

extern "C" void *osal_alloc(osal_size n)
{
	if (n > 0x4000000)
		return NULL;
	head *h = (head *)IOMalloc(n + sizeof(head));
	if (!h)
		return NULL;
	bzero(h, n + sizeof(head));
	h->n = n;
	h->magic = MAGIC;
	OSIncrementAtomic64(&kosal_live);
	return h + 1;
}

extern "C" void osal_free(void *p)
{
	if (!p)
		return;
	head *h = (head *)p - 1;
	if (h->magic != MAGIC) {
		klog("BUG: free of %p, not a block of ours; left alone", p);
		return;
	}
	h->magic = 0;
	OSDecrementAtomic64(&kosal_live);
	IOFree(h, h->n + sizeof(head));
}

/* log: text in memory for sysctl debug.rtw89_log, and the system log */
static char *logbuf;
static size_t loglen;

extern "C" void osal_log(const char *l)
{
	size_t n = strlen(l), m = 0;
	char t[24] = "";
	bool reg = !strncmp(l, "reg[", 4) || !strncmp(l, "cfg[", 4);
	if (!reg) {
		unsigned long long ms = osal_ns() / 1000000;
		m = snprintf(t, sizeof(t), "[%llu.%03llu] ", ms / 1000, ms % 1000);
	}
	IOLockLock(loglock);
	if (loglen + m + n + 1 < KLOG_SIZE) {
		memcpy(logbuf + loglen, t, m);
		memcpy(logbuf + loglen + m, l, n);
		loglen += m + n;
		logbuf[loglen++] = '\n';
	}
	IOLockUnlock(loglock);
	if (!reg && strncmp(l, "net ", 4) && !has(l, n, "address "))
		IOLog("rtw89: %s\n", l); /* names of networks and addresses stay in our own log */
}

void klog(const char *f, ...)
{
	char b[256];
	va_list a;
	va_start(a, f);
	vsnprintf(b, sizeof(b), f, a);
	va_end(a);
	osal_log(b);
}

size_t klog_get(char *to, size_t n, size_t from)
{
	IOLockLock(loglock);
	size_t r = from < loglen ? loglen - from : 0;
	if (to) {
		if (r > n)
			r = n;
		memcpy(to, logbuf + from, r);
	}
	IOLockUnlock(loglock);
	return r;
}

void klog_clear(void)
{
	IOLockLock(loglock);
	loglen = 0;
	IOLockUnlock(loglock);
}

/* time */
extern "C" unsigned long long osal_ns(void)
{
	uint64_t a, n;
	clock_get_uptime(&a);
	absolutetime_to_nanoseconds(a, &n);
	return n;
}

extern "C" void osal_sleep_us(unsigned long long us)
{
	if (!us) {
		thread_block(THREAD_CONTINUE_NULL);
		return;
	}
	int ev;
	uint64_t d = deadline(us), now; /* nobody wakes &ev: it sleeps until the time is over */
	IOLockLock(mainlock);
	for (;;) {
		clock_get_uptime(&now);
		if (now >= d)
			break;
		IOLockSleepDeadline(mainlock, &ev, *(AbsoluteTime *)&d, THREAD_UNINT);
	}
	IOLockUnlock(mainlock);
}

extern "C" void osal_delay_us(unsigned int us)
{
	while (us > 1000) {
		IODelay(1000);
		us -= 1000;
	}
	IODelay(us);
}

extern "C" void osal_random(void *p, osal_size n)
{
	read_random(p, (u_int)n);
}

/* locks */
struct osal_mutex {
	IORecursiveLock *l;
};

extern "C" osal_mutex *osal_mutex_new(void)
{
	osal_mutex *m = (osal_mutex *)osal_alloc(sizeof(*m));
	if (m && !(m->l = IORecursiveLockAlloc())) {
		osal_free(m);
		m = NULL;
	}
	return m;
}

extern "C" void osal_mutex_free(osal_mutex *m)
{
	if (m) {
		IORecursiveLockFree(m->l);
		osal_free(m);
	}
}

extern "C" void osal_mutex_lock(osal_mutex *m)
{
	IORecursiveLockLock(m->l);
}

extern "C" int osal_mutex_trylock(osal_mutex *m)
{
	return IORecursiveLockTryLock(m->l);
}

extern "C" void osal_mutex_unlock(osal_mutex *m)
{
	IORecursiveLockUnlock(m->l);
}

extern "C" int osal_mutex_held(osal_mutex *m)
{
	return IORecursiveLockHaveLock(m->l);
}

struct spin {
	IOLock *l;
	spin *next;
};

static spin *spins;

static IOLock *spinl(void *volatile *w)
{
	spin *s = (spin *)*w;
	if (s)
		return s->l;
	IOLockLock(mainlock);
	if (!(s = (spin *)*w)) {
		s = (spin *)IOMalloc(sizeof(*s));
		s->l = IOLockAlloc();
		s->next = spins;
		spins = s;
		__sync_synchronize();
		*w = s;
	}
	IOLockUnlock(mainlock);
	return s->l;
}

extern "C" void osal_spin_lock(void *volatile *w)
{
	IOLockLock(spinl(w));
}

extern "C" int osal_spin_trylock(void *volatile *w)
{
	return IOLockTryLock(spinl(w));
}

extern "C" void osal_spin_unlock(void *volatile *w)
{
	IOLockUnlock(spinl(w));
}

extern "C" void osal_spin_drain(void)
{
	while (spins) {
		spin *s = spins;
		spins = s->next;
		IOLockFree(s->l);
		IOFree(s, sizeof(*s));
	}
}

struct osal_event {
	IOLock *l;
	int n;
};

extern "C" osal_event *osal_event_new(void)
{
	osal_event *e = (osal_event *)osal_alloc(sizeof(*e));
	if (e && !(e->l = IOLockAlloc())) {
		osal_free(e);
		e = NULL;
	}
	return e;
}

extern "C" void osal_event_free(osal_event *e)
{
	if (e) {
		IOLockFree(e->l);
		osal_free(e);
	}
}

extern "C" void osal_event_post(osal_event *e)
{
	IOLockLock(e->l);
	e->n++;
	IOLockWakeup(e->l, e, true);
	IOLockUnlock(e->l);
}

extern "C" int osal_event_wait(osal_event *e, long long us)
{
	uint64_t d = us < 0 ? 0 : deadline(us), now;
	int r = 1;
	IOLockLock(e->l);
	while (!e->n) {
		if (us < 0) {
			IOLockSleep(e->l, e, THREAD_UNINT);
			continue;
		}
		clock_get_uptime(&now);
		if (now >= d) {
			r = 0;
			break;
		}
		IOLockSleepDeadline(e->l, e, *(AbsoluteTime *)&d, THREAD_UNINT);
	}
	if (r)
		e->n--;
	IOLockUnlock(e->l);
	return r;
}

struct osal_thread {
	void (*fn)(void *);
	void *arg;
	osal_event *done;
};

static void tmain(void *x, wait_result_t)
{
	osal_thread *t = (osal_thread *)x;
	t->fn(t->arg);
	osal_event_post(t->done);
	thread_terminate(current_thread());
}

extern "C" osal_thread *osal_thread_start(void (*fn)(void *), void *arg, const char *)
{
	osal_thread *t = (osal_thread *)osal_alloc(sizeof(*t));
	thread_t th;
	if (!t)
		return NULL;
	t->fn = fn;
	t->arg = arg;
	t->done = osal_event_new();
	if (!t->done || kernel_thread_start(tmain, t, &th) != KERN_SUCCESS) {
		osal_event_free(t->done);
		osal_free(t);
		return NULL;
	}
	thread_deallocate(th);
	return t;
}

extern "C" void osal_thread_join(osal_thread *t)
{
	osal_event_wait(t->done, -1);
	osal_event_free(t->done);
	osal_free(t);
}

extern "C" unsigned long osal_thread_id(void)
{
	return (unsigned long)current_thread();
}

/* DMA: contiguous chunks below 4 GB. The card gets addresses from here only, and a chunk is given
 * back only when the card is quiet. */
static struct arena ar;

static void *chunk_new(osal_size n, unsigned long long *bus, void **os)
{
	IOBufferMemoryDescriptor *b = IOBufferMemoryDescriptor::inTaskWithPhysicalMask(
		kernel_task, kIODirectionInOut | kIOMemoryPhysicallyContiguous, n, 0xfffff000ull);
	if (!b) {
		klog("no memory for DMA");
		return NULL;
	}
	if (b->prepare() != kIOReturnSuccess) {
		b->release();
		return NULL;
	}
	IOByteCount len = 0;
	addr64_t p = b->getPhysicalSegment(0, &len, kIOMemoryMapperNone);
	if (!p || len < n || p + n > 0x100000000ull || (p & 0xfff)) {
		klog("DMA memory is not as asked for: %#llx, %llu bytes", (unsigned long long)p,
		     (unsigned long long)len);
		b->complete();
		b->release();
		return NULL;
	}
	*bus = p;
	*os = b;
	bzero(b->getBytesNoCopy(), n);
	return b->getBytesNoCopy();
}

static void chunk_free(void *, void *os)
{
	IOBufferMemoryDescriptor *b = (IOBufferMemoryDescriptor *)os;
	b->complete();
	b->release();
}

extern "C" void *osal_dma_alloc(osal_size n, unsigned long long *bus)
{
	IOLockLock(dmalock);
	void *p = arena_alloc(&ar, n, bus, chunk_new);
	IOLockUnlock(dmalock);
	return p;
}

extern "C" void osal_dma_free(void *p, osal_size n)
{
	IOLockLock(dmalock);
	int r = arena_free(&ar, p, n);
	IOLockUnlock(dmalock);
	if (!r)
		klog("BUG: DMA free of %p, %lu bytes, not a block", p, n);
}

extern "C" int osal_dma_bus(const void *p, osal_size n, unsigned long long *bus)
{
	IOLockLock(dmalock);
	int r = arena_bus(&ar, p, n, bus);
	IOLockUnlock(dmalock);
	return r;
}

/* the card */
static IOService *owner;
static IOPCIDevice *dev;
static IOMemoryMap *map;
static volatile UInt8 *base;
static size_t blen;
static volatile bool on, master;
static int badacc;
static IOWorkLoop *loop;
static IOInterruptEventSource *irq;
static void (*irqfn)(void *);
static void *irqarg;

extern "C" unsigned int osal_pci_cfg_read(void *, int r, int s)
{
	return s == 1   ? dev->extendedConfigRead8(r)
	       : s == 2 ? dev->extendedConfigRead16(r)
			: dev->extendedConfigRead32(r);
}

extern "C" void osal_pci_cfg_write(void *, int r, int s, unsigned int v)
{
	if (kosal_trace)
		klog("cfg[%#x] <- %#x (%d)", r, v, s);
	if (s == 1)
		dev->extendedConfigWrite8(r, v);
	else if (s == 2)
		dev->extendedConfigWrite16(r, v);
	else
		dev->extendedConfigWrite32(r, v);
}

extern "C" int osal_pci_find_cap(void *, int id)
{
	IOByteCount o = 0;
	return dev->extendedFindPCICapability(id, &o) ? (int)o : 0;
}

extern "C" int osal_pci_find_ext_cap(void *, int id)
{
	IOByteCount o = 0;
	return dev->extendedFindPCICapability(-(UInt32)id, &o) ? (int)o : 0;
}

extern "C" void *osal_pci_map(void *, osal_size *len)
{
	if (!map) {
		map = dev->mapDeviceMemoryWithRegister(kIOPCIConfigBaseAddress2,
						       kIOMapInhibitCache);
		if (!map) {
			klog("the registers cannot be mapped");
			return NULL;
		}
		base = (volatile UInt8 *)map->getVirtualAddress();
		blen = map->getLength();
	}
	*len = blen;
	return (void *)base;
}

extern "C" void osal_pci_unmap(void *, void *)
{
	base = NULL;
	OSSafeReleaseNULL(map);
}

extern "C" int osal_pci_enable(void *, int o)
{
	dev->setMemoryEnable(o);
	on = (dev->extendedConfigRead16(kIOPCIConfigCommand) & kIOPCICommandMemorySpace) != 0;
	return on == !!o;
}

extern "C" void osal_pci_master(void *, int o)
{
	dev->setBusMasterEnable(o);
	master = o;
}

static void irq_action(OSObject *, IOInterruptEventSource *, int)
{
	if (irqfn)
		irqfn(irqarg);
}

extern "C" int osal_pci_irq(void *, void (*fn)(void *), void *arg)
{
	if (irq) {
		irq->disable();
		loop->removeEventSource(irq);
		OSSafeReleaseNULL(irq);
	} /* returns when no action runs any more */
	OSSafeReleaseNULL(loop);
	irqfn = fn;
	irqarg = arg;
	if (!fn)
		return 1;
	int i, t;
	for (i = 0; dev->getInterruptType(i, &t) == kIOReturnSuccess; i++)
		if (t & kIOInterruptTypePCIMessaged)
			break;
	if (dev->getInterruptType(i, &t) != kIOReturnSuccess) {
		klog("no message interrupt for the card");
		return 0;
	} /* a shared line is not used: it could storm */
	loop = IOWorkLoop::workLoop();
	irq = loop ? IOInterruptEventSource::interruptEventSource(owner, irq_action, dev, i) : NULL;
	if (!irq || loop->addEventSource(irq) != kIOReturnSuccess) {
		klog("interrupt %d refused", i);
		OSSafeReleaseNULL(irq);
		OSSafeReleaseNULL(loop);
		return 0;
	}
	irq->enable();
	return 1;
}

static bool ok(const volatile void *a, int s)
{
	size_t o = (volatile UInt8 *)a - base;
	if (base && on && o + s <= blen && !(o & (s - 1)))
		return true;
	if (badacc++ < 20)
		klog("BUG: access to %#lx (%d bytes) refused", (unsigned long)o, s);
	return false;
}
#ifndef MMIO_R /* test/fakekern puts the pretended card here */
#define MMIO_R(T, a) (*(const volatile T *)(a))
#define MMIO_W(T, a, v) (*(volatile T *)(a) = (v))
#endif
extern "C" unsigned char osal_read8(const volatile void *a)
{
	return ok(a, 1) ? MMIO_R(UInt8, a) : 0xff;
}

extern "C" unsigned short osal_read16(const volatile void *a)
{
	return ok(a, 2) ? MMIO_R(UInt16, a) : 0xffff;
}

extern "C" unsigned int osal_read32(const volatile void *a)
{
	return ok(a, 4) ? MMIO_R(UInt32, a) : ~0u;
}

#define TR(s)            \
	if (kosal_trace) \
	klog("reg[%05lx] <- %0*x", (unsigned long)((volatile UInt8 *)a - base), s * 2, v)

extern "C" void osal_write8(volatile void *a, unsigned char v)
{
	if (ok(a, 1)) {
		TR(1);
		__sync_synchronize();
		MMIO_W(UInt8, a, v);
	}
}

extern "C" void osal_write16(volatile void *a, unsigned short v)
{
	if (ok(a, 2)) {
		TR(2);
		__sync_synchronize();
		MMIO_W(UInt16, a, v);
	}
}

extern "C" void osal_write32(volatile void *a, unsigned int v)
{
	if (ok(a, 4)) {
		TR(4);
		__sync_synchronize();
		MMIO_W(UInt32, a, v);
	}
}

extern "C" const void *osal_firmware(const char *name, osal_size *len)
{
	if (strcmp(name, "rtw89/rtw8852c_fw-2.bin"))
		return NULL;
	*len = rtw_fw_end - rtw_fw;
	return rtw_fw;
}

bool kosal_init(void)
{
	mainlock = IOLockAlloc();
	loglock = IOLockAlloc();
	dmalock = IOLockAlloc();
	logbuf = (char *)IOMalloc(KLOG_SIZE);
	loglen = 0;
	return mainlock && loglock && dmalock && logbuf;
}

void kosal_exit(void)
{
	if (logbuf)
		IOFree(logbuf, KLOG_SIZE);
	if (mainlock)
		IOLockFree(mainlock);
	if (loglock)
		IOLockFree(loglock);
	if (dmalock)
		IOLockFree(dmalock);
	logbuf = NULL;
	mainlock = loglock = dmalock = NULL;
}

void kosal_session(IOService *o, IOPCIDevice *d)
{
	owner = o;
	dev = d;
	badacc = 0;
	master = false;
}

int kosal_session_end(void)
{
	osal_pci_irq(NULL, NULL, NULL);
	dev->setBusMasterEnable(false);
	master = false;
	int c = osal_pci_find_cap(NULL, kIOPCIPCIExpressCapability), i;
	UInt16 st = 0;
	for (i = 0; i < 100; i++) {
		st = c ? dev->extendedConfigRead16(c + 10) : 0xffff;
		if (st == 0xffff || !(st & 0x20))
			break;
		IOSleep(10);
	} /* device status: transactions pending */
	bool quiet = st != 0xffff && !(st & 0x20) &&
		     !(dev->extendedConfigRead16(kIOPCIConfigCommand) & kIOPCICommandBusMaster);
	if (map)
		osal_pci_unmap(NULL, NULL);
	klog("DMA memory: %lu KB at most, %d chunks, %u blocks not given back", ar.peak / 1024,
	     ar.n, ar.blocks);
	if (quiet)
		arena_end(&ar, chunk_free);
	else
		klog("the card is not quiet (device status %#x): its memory stays reserved until "
		     "the restart",
		     st);
	return quiet;
}

/* ---- one use of the card, from opening it to giving it back as it was found; for both kexts */
static UInt16 s_cmd, s_pm;
static IOByteCount s_pc;
static UInt32 s_bar[2];
static bool s_known; /* the address it had at the first use; after a sleep macOS has to give it back
			first */

int kosal_card_end(IOService *me, IOPCIDevice *card, int what, int r, volatile int *spoiled)
{
	if (!kosal_session_end())
		*spoiled = 1;
	card->setMemoryEnable((s_cmd & kIOPCICommandMemorySpace) != 0);
	if (s_pc && (s_pm & 3))
		card->extendedConfigWrite16(s_pc + 4, s_pm & ~0x8000);
	klog("step %d: %s (%d); command now %04x", what, r ? "FAILED" : "good", r,
	     card->extendedConfigRead16(kIOPCIConfigCommand));
	card->close(me);
	return r;
}

int kosal_card_begin(IOService *me, IOPCIDevice *card, int what, volatile int *spoiled)
{
	UInt32 id = card->extendedConfigRead32(0), bar[6];
	s_cmd = card->extendedConfigRead16(kIOPCIConfigCommand);
	s_pm = 0;
	s_pc = 0;
	if (s_known && (id != 0xc85210ec || card->extendedConfigRead32(0x18) != s_bar[0] ||
			card->extendedConfigRead32(0x1c) != s_bar[1])) {
		klog("the card is not back yet: id %08x, BAR2 %08x %08x", id,
		     card->extendedConfigRead32(0x18), card->extendedConfigRead32(0x1c));
		return -EAGAIN;
	}
	klog("step %d: id %08x, subsystem %08x, command %04x, status %04x", what, id,
	     card->extendedConfigRead32(0x2c), s_cmd, card->extendedConfigRead16(6));
	if (id != 0xc85210ec) {
		klog("this is not the card");
		return -ENODEV;
	}
	for (int i = 0; i < 6; i++)
		bar[i] = card->extendedConfigRead32(0x10 + 4 * i);
	if (!(bar[2] & ~0xfu) && !bar[3]) {
		klog("its registers have no address");
		return -EIO;
	}
	if (!card->open(me)) {
		klog("somebody else uses the card");
		return -EBUSY;
	}
	kosal_session(me, card);
	if (card->extendedFindPCICapability(kIOPCIPowerManagementCapability, &s_pc))
		s_pm = card->extendedConfigRead16(s_pc + 4);
	else
		s_pc = 0;
	klog("BAR2 %08x %08x, power state D%d (%04x)", bar[2], bar[3], s_pm & 3, s_pm);
	if (s_pc && (s_pm & 3)) {
		card->extendedConfigWrite16(s_pc + 4, s_pm & ~3 & ~0x8000);
		IOSleep(20);
		for (int i = 0; i < 6; i++)
			if (card->extendedConfigRead32(0x10 + 4 * i) != bar[i])
				card->extendedConfigWrite32(0x10 + 4 * i, bar[i]);
		klog("after D0: %04x, BAR2 %08x %08x", card->extendedConfigRead16(s_pc + 4),
		     card->extendedConfigRead32(0x18), card->extendedConfigRead32(0x1c));
	}
	if ((s_pc && (card->extendedConfigRead16(s_pc + 4) & 3)) ||
	    card->extendedConfigRead32(0x18) != bar[2] ||
	    card->extendedConfigRead32(0x1c) != bar[3]) {
		klog("the card does not come to D0 with its address");
		return kosal_card_end(me, card, what, -EIO, spoiled);
	}
	s_bar[0] = bar[2];
	s_bar[1] = bar[3];
	s_known = true;
	return 0;
}
