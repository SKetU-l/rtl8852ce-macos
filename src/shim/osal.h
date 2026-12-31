/* SPDX-License-Identifier: GPL-2.0-only */
/* What the Linux-style code needs from the system below it. Two implementations: osal_user.c (tests
 * on any Mac, mock card) and osal_kext.cpp (macOS kernel). No Apple and no Linux header is needed
 * here, so both worlds can include it. */
#ifndef OSAL_H
#define OSAL_H
#ifdef __cplusplus
extern "C" {
#endif
typedef unsigned long osal_size;
typedef struct osal_mutex osal_mutex;
typedef struct osal_event osal_event;
typedef struct osal_thread osal_thread;
void *osal_alloc(osal_size n); /* zeroed; may sleep only when the caller may */
void osal_free(void *p);
void osal_log(const char *line); /* one finished line */
unsigned long long osal_ns(void); /* monotonic */
void osal_sleep_us(unsigned long long us); /* gives the CPU away */
void osal_delay_us(unsigned int us); /* busy */
void osal_random(void *p, osal_size n);
osal_mutex *osal_mutex_new(void); /* recursive: Linux takes the wiphy lock around code that we enter
				     from several sides */
void osal_mutex_free(osal_mutex *);
void osal_mutex_lock(osal_mutex *);
int osal_mutex_trylock(osal_mutex *);
void osal_mutex_unlock(osal_mutex *);
int osal_mutex_held(osal_mutex *); /* by the calling thread */
/* A Linux spin lock is one word inside a structure, set to 0 at first and never destroyed. No code
 * of ours runs in a real interrupt, so it may block: the word becomes a pointer to a mutex at the
 * first use; osal_spin_drain frees all of them when the driver ends. */
void osal_spin_lock(void *volatile *l);
int osal_spin_trylock(void *volatile *l);
void osal_spin_unlock(void *volatile *l);
void osal_spin_drain(void);
/* counting event: post adds one, wait takes one or gives up. timeout_us < 0: for ever. returns 1 =
 * got one, 0 = time is over */
osal_event *osal_event_new(void);
void osal_event_free(osal_event *);
void osal_event_post(osal_event *);
int osal_event_wait(osal_event *, long long timeout_us);
osal_thread *osal_thread_start(void (*fn)(void *), void *arg, const char *name);
void osal_thread_join(osal_thread *);
unsigned long osal_thread_id(void);
/* DMA memory: physically contiguous, below 4 GB, from one arena, so that every address given to the
 * card lies in memory that is ours. */
void *osal_dma_alloc(osal_size n, unsigned long long *bus);
void osal_dma_free(void *p, osal_size n);
int osal_dma_bus(const void *p, osal_size n,
		 unsigned long long *bus); /* 1 = p..p+n lies in the arena */
/* the card */
unsigned int osal_pci_cfg_read(void *dev, int reg, int size);
void osal_pci_cfg_write(void *dev, int reg, int size, unsigned int v);
int osal_pci_find_cap(void *dev, int id);
int osal_pci_find_ext_cap(void *dev, int id);
void *osal_pci_map(void *dev, osal_size *len);
void osal_pci_unmap(void *dev, void *base);
int osal_pci_enable(void *dev, int on); /* memory space */
void osal_pci_master(void *dev, int on);
int osal_pci_irq(void *dev, void (*fn)(void *),
		 void *arg); /* fn runs in a thread; fn == 0: take the interrupt away */
unsigned char osal_read8(const volatile void *a);
unsigned short osal_read16(const volatile void *a);
unsigned int osal_read32(const volatile void *a);
void osal_write8(volatile void *a, unsigned char v);
void osal_write16(volatile void *a, unsigned short v);
void osal_write32(volatile void *a, unsigned int v);
/* firmware and settings */
const void *osal_firmware(const char *name, osal_size *len); /* stays valid */
#ifdef __cplusplus
}
#endif
#endif
