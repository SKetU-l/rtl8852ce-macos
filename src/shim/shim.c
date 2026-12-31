// SPDX-License-Identifier: GPL-2.0-only
/* The bodies behind include/shim.h, on top of osal.h. Portable: no system header. */
#include <shim.h>
#include <linux/workqueue.h>

/* ---- messages ---- */
struct out {
	char *b;
	size_t n, len;
};

static void oc(struct out *o, char c)
{
	if (o->len + 1 < o->n)
		o->b[o->len] = c;
	o->len++;
}

static void os_(struct out *o, const char *s, int prec, int width, bool left)
{
	int l = 0;
	if (!s)
		s = "(null)";
	while ((prec < 0 || l < prec) && s[l])
		l++;
	if (!left)
		while (width-- > l)
			oc(o, ' ');
	for (int i = 0; i < l; i++)
		oc(o, s[i]);
	if (left)
		while (width-- > l)
			oc(o, ' ');
}

static void onum(struct out *o, u64 v, unsigned base, bool neg, bool up, int width, int prec,
		 bool left, bool zero, bool alt, char sign)
{
	char t[72];
	int n = 0;
	const char *d = up ? "0123456789ABCDEF" : "0123456789abcdef";
	char pre[3] = "";
	int pn = 0;
	if (alt && base == 16 && v) {
		pre[pn++] = '0';
		pre[pn++] = up ? 'X' : 'x';
	}
	do {
		t[n++] = d[v % base];
		v /= base;
	} while (v);
	while (n < prec && n < 70)
		t[n++] = '0';
	if (neg)
		sign = '-';
	int w = n + pn + (sign != 0);
	if (zero && !left && prec < 0)
		while (w < width && n < 70) {
			t[n++] = '0';
			w++;
		}
	if (!left)
		while (width-- > w)
			oc(o, ' ');
	if (sign)
		oc(o, sign);
	for (int i = 0; i < pn; i++)
		oc(o, pre[i]);
	while (n)
		oc(o, t[--n]);
	if (left)
		while (width-- > w)
			oc(o, ' ');
}

static void fmt(struct out *o, const char *f, va_list ap)
{
	for (; *f; f++) {
		if (*f != '%') {
			oc(o, *f);
			continue;
		}
		bool left = 0, zero = 0, alt = 0;
		char sign = 0;
		int width = 0, prec = -1, lng = 0;
		bool starw = false;
		for (f++;; f++) {
			if (*f == '-')
				left = 1;
			else if (*f == '0')
				zero = 1;
			else if (*f == '#')
				alt = 1;
			else if (*f == '+')
				sign = '+';
			else if (*f == ' ')
				sign = ' ';
			else
				break;
		}
		if (*f == '*') {
			width = va_arg(ap, int);
			starw = true;
			if (width < 0) {
				left = 1;
				width = -width;
			}
			f++;
		} else
			while (isdigit(*f))
				width = width * 10 + *f++ - '0';
		if (*f == '.') {
			prec = 0;
			f++;
			if (*f == '*') {
				prec = va_arg(ap, int);
				f++;
			} else
				while (isdigit(*f))
					prec = prec * 10 + *f++ - '0';
		}
		for (;; f++) {
			if (*f == 'l')
				lng++;
			else if (*f == 'z' || *f == 'j' || *f == 't')
				lng = 2;
			else if (*f == 'h')
				lng--;
			else
				break;
		}
		switch (*f) {
		case 'd':
		case 'i': {
			s64 v = lng > 0 ? va_arg(ap, s64) : va_arg(ap, int);
			if (lng == -1)
				v = (short)v;
			if (lng <= -2)
				v = (s8)v;
			onum(o, v < 0 ? -(u64)v : (u64)v, 10, v < 0, 0, width, prec, left, zero, 0,
			     sign);
			break;
		}
		case 'u':
		case 'x':
		case 'X':
		case 'o': {
			u64 v = lng > 0 ? va_arg(ap, u64) : va_arg(ap, unsigned);
			if (lng == -1)
				v = (u16)v;
			if (lng <= -2)
				v = (u8)v;
			onum(o, v,
			     *f == 'u'   ? 10
			     : *f == 'o' ? 8
					 : 16,
			     0, *f == 'X', width, prec, left, zero, alt, 0);
			break;
		}
		case 'c':
			oc(o, va_arg(ap, int));
			break;
		case 's':
			os_(o, va_arg(ap, const char *), prec, width, left);
			break;
		case '%':
			oc(o, '%');
			break;
		case 'p': {
			void *p = va_arg(ap, void *);
			const u8 *b = p;
			const char *h = "0123456789abcdef";
			if (f[1] == 'M' || f[1] == 'm') {
				char sep = f[1] == 'M' ? ':' : 0;
				f++;
				if (*(f + 1) == 'F') {
					sep = '-';
					f++;
				}
				for (int i = 0; i < 6; i++) {
					if (i && sep)
						oc(o, sep);
					oc(o, h[b[i] >> 4]);
					oc(o, h[b[i] & 15]);
				}
			} else if (f[1] == 'h') {
				char sep = ' ';
				f++;
				if (f[1] == 'C') {
					sep = ':';
					f++;
				} else if (f[1] == 'D') {
					sep = '-';
					f++;
				} else if (f[1] == 'N') {
					sep = 0;
					f++;
				}
				int n = width ? width : 1;
				if (n > 64)
					n = 64;
				for (int i = 0; i < n; i++) {
					if (i && sep)
						oc(o, sep);
					oc(o, h[b[i] >> 4]);
					oc(o, h[b[i] & 15]);
				}
			} else if (f[1] == 'V') {
				struct va_format *v = p;
				va_list c;
				f++;
				va_copy(c, *v->va);
				fmt(o, v->fmt, c);
				va_end(c);
			} else if (f[1] == 'e') {
				f++;
				onum(o, -(long)p, 10, true, 0, width, -1, left, 0, 0, 0);
			} else {
				oc(o, '0');
				oc(o, 'x');
				onum(o, (u64)p, 16, 0, 0, 0, -1, 0, 0, 0, 0);
			}
			break;
		}
		default:
			oc(o, '%');
			if (*f)
				oc(o, *f);
			else
				return;
		}
	}
}

static int vs(char *b, size_t n, const char *f, va_list a)
{
	struct out o = {b, n, 0};
	fmt(&o, f, a);
	if (n)
		b[o.len < n ? o.len : n - 1] = 0;
	return o.len;
}

int snprintf(char *b, unsigned long n, const char *f, ...)
{
	va_list a;
	va_start(a, f);
	int r = vs(b, n, f, a);
	va_end(a);
	return r;
}

int vscnprintf(char *b, size_t n, const char *f, va_list a)
{
	int r = vs(b, n, f, a);
	return n == 0 ? 0 : (size_t)r >= n ? (int)n - 1 : r;
}

int scnprintf(char *b, size_t n, const char *f, ...)
{
	va_list a;
	va_start(a, f);
	int r = vscnprintf(b, n, f, a);
	va_end(a);
	return r;
}

void vprintk_(const char *lvl, const char *f, va_list a)
{
	char b[400];
	int n = scnprintf(b, sizeof(b), "%s", lvl);
	n += vscnprintf(b + n, sizeof(b) - n, f, a);
	while (n && b[n - 1] == '\n')
		b[--n] = 0;
	osal_log(b);
}

void printk_(const char *lvl, const char *f, ...)
{
	va_list a;
	va_start(a, f);
	vprintk_(lvl, f, a);
	va_end(a);
}

void shim_hexdump(const char *pre, const void *p, size_t n)
{
	const u8 *b = p;
	if (n > 512)
		n = 512;
	for (size_t i = 0; i < n; i += 16)
		printk_("", "%s%04lx: %*ph", pre, i, (int)min(n - i, 16ul), b + i);
}

int shim_warn(const char *file, int line, const char *what)
{
	const char *s = file;
	for (const char *c = file; *c; c++)
		if (*c == '/')
			s = c + 1;
	printk_("WARNING: ", "%s:%d: %s", s, line, what);
	return 1;
}

/* ---- memory ---- */
void kfree(const void *p)
{
	if (p)
		osal_free((void *)p);
}

void *kmemdup(const void *p, size_t n, gfp_t g)
{
	void *q = osal_alloc(n);
	if (q)
		memcpy(q, p, n);
	return q;
}

char *kstrdup(const char *s, gfp_t g)
{
	return s ? kmemdup(s, strlen(s) + 1, g) : NULL;
}

ssize_t strscpy_(char *d, const char *s, size_t n)
{
	size_t i = 0;
	if (!n)
		return -EINVAL;
	for (; i + 1 < n && s[i]; i++)
		d[i] = s[i];
	d[i] = 0;
	return s[i] ? -EINVAL : (ssize_t)i;
}

void *memchr_inv(const void *p, int c, size_t n)
{
	const u8 *b = p;
	for (; n--; b++)
		if (*b != (u8)c)
			return (void *)b;
	return NULL;
}

void sort(void *base, size_t n, size_t s, int (*cmp)(const void *, const void *),
	  void (*sw)(void *, void *, int))
{
	u8 *b = base; /* insertion sort: the driver sorts a handful of entries */
	for (size_t i = 1; i < n; i++)
		for (size_t j = i; j && cmp(b + (j - 1) * s, b + j * s) > 0; j--)
			for (size_t k = 0; k < s; k++)
				swap(b[(j - 1) * s + k], b[j * s + k]);
}

int hex2bin(u8 *d, const char *s, size_t n)
{
	while (n--) {
		int v = 0;
		for (int i = 0; i < 2; i++, s++) {
			int c = *s | 32;
			v <<= 4;
			if (isdigit(*s))
				v |= *s - '0';
			else if (c >= 'a' && c <= 'f')
				v |= c - 'a' + 10;
			else
				return -EINVAL;
		}
		*d++ = v;
	}
	return 0;
}

u32 crc32_le(u32 c, const void *p, size_t n)
{
	const u8 *b = p;
	while (n--) {
		c ^= *b++;
		for (int k = 0; k < 8; k++)
			c = c >> 1 ^ (0xedb88320u & -(c & 1));
	}
	return c;
}

/* ---- mutex, completion ---- */
void mutex_init_(struct mutex *m)
{
	m->m = osal_mutex_new();
}

void mutex_destroy(struct mutex *m)
{
	if (m->m)
		osal_mutex_free(m->m);
	m->m = NULL;
}

void mutex_lock(struct mutex *m)
{
	osal_mutex_lock(m->m);
}

void mutex_unlock(struct mutex *m)
{
	osal_mutex_unlock(m->m);
}

int mutex_trylock(struct mutex *m)
{
	return osal_mutex_trylock(m->m);
}

bool mutex_is_locked(struct mutex *m)
{
	return osal_mutex_held(m->m);
}

/* A completion may lie in memory that is freed right after it, and is never destroyed: the one who
 * waits brings the event. */
static spinlock_t comp_lock;

void init_completion(struct completion *c)
{
	c->e = NULL;
	c->done = 0;
}

void reinit_completion(struct completion *c)
{
	spin_lock(&comp_lock);
	c->done = 0;
	spin_unlock(&comp_lock);
}

static void comp_add(struct completion *c, int n)
{
	spin_lock(&comp_lock);
	c->done = c->done > 1 << 29 ? c->done : c->done + n;
	if (c->e)
		osal_event_post(c->e);
	spin_unlock(&comp_lock);
}

void complete(struct completion *c)
{
	comp_add(c, 1);
}

void complete_all(struct completion *c)
{
	comp_add(c, 1 << 30);
}

bool completion_done(struct completion *c)
{
	return c->done != 0;
}

void shim_completion_free(struct completion *c) {}

unsigned long wait_for_completion_timeout(struct completion *c, unsigned long ms)
{
	osal_event *e = osal_event_new();
	u64 end = osal_ns() + (u64)ms * 1000000;
	unsigned long r = 0;
	bool mine = false;
	for (;;) {
		spin_lock(&comp_lock);
		if (c->done) {
			if (c->done < 1 << 29)
				c->done--;
			r = 1;
		} else if (!c->e) {
			c->e = e;
			mine = true;
		}
		if (r || osal_ns() >= end) {
			if (mine)
				c->e = NULL;
			spin_unlock(&comp_lock);
			break;
		}
		spin_unlock(&comp_lock);
		u64 now = osal_ns();
		long long us = now >= end ? 0 : (end - now) / 1000 + 1;
		osal_event_wait(e, mine ? min(us, 1000000ll)
					: min(us, 1000ll)); /* a second waiter has no event of its
							       own: it looks every ms */
	}
	osal_event_free(e);
	if (r) {
		u64 now = osal_ns();
		r = now < end ? max((unsigned long)((end - now) / 1000000), 1ul) : 1;
	}
	return r;
}

void wait_for_completion(struct completion *c)
{
	while (!wait_for_completion_timeout(c, 1000000))
		;
}

/* ---- timers: one thread ---- */
static struct {
	spinlock_t l;
	struct list_head list;
	osal_event *e;
	osal_thread *t;
	volatile bool stop;
	struct timer_list *volatile running;
	unsigned long tid;
} T;

static void timer_main(void *x)
{
	T.tid = osal_thread_id();
	while (!T.stop) {
		struct timer_list *t = NULL;
		long long us = 1000000;
		u64 now = osal_ns();
		spin_lock(&T.l);
		if (!list_empty(&T.list)) {
			t = list_first_entry(&T.list, struct timer_list, entry);
			if (t->expires_ns > now) {
				us = min((u64)us, (t->expires_ns - now) / 1000 + 1);
				t = NULL;
			} else {
				list_del_init(&t->entry);
				t->pending = 0;
				T.running = t;
			}
		}
		spin_unlock(&T.l);
		if (t) {
			t->function(t);
			T.running = NULL;
		} else
			osal_event_wait(T.e, us);
	}
}

int mod_timer(struct timer_list *t, unsigned long expires)
{
	long d = expires - jiffies;
	struct timer_list *p;
	int was;
	spin_lock(&T.l);
	was = t->pending;
	if (was)
		list_del_init(&t->entry);
	t->expires = expires;
	t->expires_ns = osal_ns() + (d > 0 ? (u64)d * 1000000 : 0);
	t->pending = 1;
	list_for_each_entry (p, &T.list, entry)
		if (p->expires_ns > t->expires_ns)
			break;
	list_add_tail(&t->entry, &p->entry);
	spin_unlock(&T.l);
	osal_event_post(T.e);
	return was;
}

int timer_delete(struct timer_list *t)
{
	int was;
	spin_lock(&T.l);
	was = t->pending;
	if (was) {
		list_del_init(&t->entry);
		t->pending = 0;
	}
	spin_unlock(&T.l);
	return was;
}

int timer_delete_sync(struct timer_list *t)
{
	int r = timer_delete(t);
	if (osal_thread_id() != T.tid)
		while (T.running == t)
			osal_sleep_us(200);
	return r | timer_delete(t);
}

int timer_shutdown_sync(struct timer_list *t)
{
	return timer_delete_sync(t);
}

/* ---- work queues: one thread each, so every queue is an ordered one ---- */
struct workqueue_struct {
	spinlock_t l;
	struct list_head list;
	osal_event *e;
	osal_thread *t;
	volatile bool stop;
	struct work_struct *volatile running;
	unsigned long tid;
	char name[24];
};
struct workqueue_struct *system_wq;
static struct workqueue_struct *napi_wq;

static void wq_main(void *x)
{
	struct workqueue_struct *q = x;
	q->tid = osal_thread_id();
	for (;;) {
		struct work_struct *w = NULL;
		spin_lock(&q->l);
		if (!list_empty(&q->list)) {
			w = list_first_entry(&q->list, struct work_struct, entry);
			list_del_init(&w->entry);
			q->running = w;
			w->pending = 0;
		}
		spin_unlock(&q->l);
		if (w) {
			w->func(w);
			q->running = NULL;
		} /* w may be gone after this */
		else if (q->stop)
			return;
		else
			osal_event_wait(q->e, 1000000);
	}
}

struct workqueue_struct *shim_wq_new(const char *name)
{
	struct workqueue_struct *q = kzalloc_obj(*q);
	if (!q)
		return NULL;
	INIT_LIST_HEAD(&q->list);
	strscpy(q->name, name);
	q->e = osal_event_new();
	q->t = osal_thread_start(wq_main, q, q->name);
	return q;
}

void destroy_workqueue(struct workqueue_struct *q)
{
	if (!q)
		return;
	q->stop = true;
	osal_event_post(q->e);
	osal_thread_join(q->t);
	osal_event_free(q->e);
	kfree(q);
}

bool queue_work(struct workqueue_struct *q, struct work_struct *w)
{
	bool r = false;
	if (!q)
		return false;
	spin_lock(&q->l);
	if (!w->pending) {
		w->pending = 1;
		w->wq = q;
		list_add_tail(&w->entry, &q->list);
		r = true;
	}
	spin_unlock(&q->l);
	if (r)
		osal_event_post(q->e);
	return r;
}

bool cancel_work(struct work_struct *w)
{
	struct workqueue_struct *q = w->wq;
	bool r = false;
	if (!q)
		return false;
	spin_lock(&q->l);
	if (w->pending) {
		list_del_init(&w->entry);
		w->pending = 0;
		r = true;
	}
	spin_unlock(&q->l);
	return r;
}

static void work_settle(struct work_struct *w)
{
	struct workqueue_struct *q = w->wq;
	if (q && osal_thread_id() != q->tid)
		while (q->running == w)
			osal_sleep_us(200);
}

bool cancel_work_sync(struct work_struct *w)
{
	bool r = cancel_work(w);
	work_settle(w);
	return cancel_work(w) | r;
}

bool flush_work(struct work_struct *w)
{
	struct workqueue_struct *q = w->wq;
	bool r = w->pending;
	if (!q || osal_thread_id() == q->tid)
		return false;
	while (w->pending || q->running == w)
		osal_sleep_us(200);
	return r;
}

void flush_workqueue(struct workqueue_struct *q)
{
	while (!list_empty(&q->list) || q->running)
		osal_sleep_us(200);
}

void drain_workqueue(struct workqueue_struct *q)
{
	flush_workqueue(q);
}

void shim_dwork_timer(struct timer_list *t)
{
	struct delayed_work *d = container_of(t, struct delayed_work, timer);
	queue_work(d->wq, &d->work);
}

bool queue_delayed_work(struct workqueue_struct *q, struct delayed_work *d, unsigned long ms)
{
	if (d->timer.pending || d->work.pending)
		return false;
	d->wq = q;
	if (!ms)
		return queue_work(q, &d->work);
	mod_timer(&d->timer, jiffies + ms);
	return true;
}

bool cancel_delayed_work(struct delayed_work *d)
{
	return timer_delete(&d->timer) | cancel_work(&d->work);
}

bool cancel_delayed_work_sync(struct delayed_work *d)
{
	bool r = timer_delete_sync(&d->timer);
	return cancel_work_sync(&d->work) | r;
}

bool mod_delayed_work(struct workqueue_struct *q, struct delayed_work *d, unsigned long ms)
{
	bool r = cancel_delayed_work(d);
	queue_delayed_work(q, d, ms);
	return r;
}

bool flush_delayed_work(struct delayed_work *d)
{
	if (timer_delete_sync(&d->timer))
		queue_work(d->wq, &d->work);
	return flush_work(&d->work);
}

/* ---- RCU: what readers may still hold is freed later ---- */
struct rcu_item {
	struct rcu_item *next;
	void *p;
	struct rcu_head *h;
	u64 when;
};

static spinlock_t rcu_l;
static struct rcu_item *rcu_first, **rcu_last = &rcu_first;
static struct delayed_work rcu_work;
static void rcu_item_free(struct rcu_item *i);

static void rcu_run(bool all)
{
	for (;;) {
		struct rcu_item *i;
		spin_lock(&rcu_l);
		i = rcu_first;
		if (i && (all || i->when <= osal_ns())) {
			rcu_first = i->next;
			if (!rcu_first)
				rcu_last = &rcu_first;
		} else
			i = NULL;
		spin_unlock(&rcu_l);
		if (!i)
			return;
		if (i->h)
			i->h->func(i->h);
		else
			kfree(i->p);
		rcu_item_free(i);
	}
}

static void rcu_worker(struct work_struct *w)
{
	rcu_run(false);
	if (rcu_first)
		queue_delayed_work(system_wq, &rcu_work, 500);
}
static struct rcu_item rcu_spare[64];
static u8 rcu_used[64]; /* for the moment when there is no memory: giving back must not fail */

static struct rcu_item *rcu_item(void)
{
	struct rcu_item *i = kzalloc_obj(*i);
	if (i)
		return i;
	for (int k = 0; k < 64; k++)
		if (!__atomic_exchange_n(&rcu_used[k], 1, __ATOMIC_SEQ_CST)) {
			memset(&rcu_spare[k], 0, sizeof(*i));
			return &rcu_spare[k];
		}
	printk_("BUG: ", "no memory to free memory");
	return NULL;
}

static void rcu_item_free(struct rcu_item *i)
{
	if (i >= rcu_spare && i < rcu_spare + 64)
		__atomic_store_n(&rcu_used[i - rcu_spare], 0, __ATOMIC_SEQ_CST);
	else
		kfree(i);
}

static void rcu_add(void *p, struct rcu_head *h)
{
	struct rcu_item *i = rcu_item();
	if (!i)
		return;
	i->p = p;
	i->h = h;
	i->when = osal_ns() + 1000000000ull;
	spin_lock(&rcu_l);
	*rcu_last = i;
	rcu_last = &i->next;
	spin_unlock(&rcu_l);
	queue_delayed_work(system_wq, &rcu_work, 1000);
}

void shim_kfree_rcu(void *p)
{
	if (p)
		rcu_add(p, NULL);
}

void call_rcu(struct rcu_head *h, void (*f)(struct rcu_head *))
{
	h->func = f;
	rcu_add(NULL, h);
}

int shim_start(void)
{
	spin_lock_init(&comp_lock);
	spin_lock_init(&rcu_l);
	spin_lock_init(&T.l);
	INIT_LIST_HEAD(&T.list);
	T.stop = false;
	T.running = NULL;
	T.e = osal_event_new();
	T.t = osal_thread_start(timer_main, NULL, "rtw89-timer");
	system_wq = shim_wq_new("rtw89-work");
	napi_wq = shim_wq_new("rtw89-rx");
	INIT_DELAYED_WORK(&rcu_work, rcu_worker);
	rcu_last = &rcu_first;
	rcu_first = NULL;
	return system_wq && napi_wq && T.t ? 0 : -ENOMEM;
}

void shim_stop(void)
{
	cancel_delayed_work_sync(&rcu_work);
	destroy_workqueue(napi_wq);
	destroy_workqueue(system_wq);
	napi_wq = system_wq = NULL;
	T.stop = true;
	osal_event_post(T.e);
	osal_thread_join(T.t);
	osal_event_free(T.e);
	rcu_run(true);
	osal_spin_drain();
}

/* ---- devices ---- */
struct devres {
	struct list_head l;
	u8 data[] __aligned(16);
};

void *devm_kzalloc(struct device *d, size_t n, gfp_t g)
{
	struct devres *r = osal_alloc(sizeof(*r) + n);
	if (!r)
		return NULL;
	spin_lock(&d->devres_lock);
	if (!d->devres.next)
		INIT_LIST_HEAD(&d->devres);
	list_add(&r->l, &d->devres);
	spin_unlock(&d->devres_lock);
	return r->data;
}

void *devm_kmemdup(struct device *d, const void *p, size_t n, gfp_t g)
{
	void *q = devm_kzalloc(d, n, g);
	if (q)
		memcpy(q, p, n);
	return q;
}

void devm_kfree(struct device *d, const void *p)
{
	if (!p)
		return;
	struct devres *r = container_of((const u8(*)[])p, struct devres, data);
	spin_lock(&d->devres_lock);
	list_del(&r->l);
	spin_unlock(&d->devres_lock);
	kfree(r);
}

void shim_devres_release(struct device *d)
{
	if (!d->devres.next)
		return;
	while (!list_empty(&d->devres)) {
		struct devres *r = list_first_entry(&d->devres, struct devres, l);
		list_del(&r->l);
		kfree(r);
	}
}

int request_firmware(const struct firmware **fw, const char *name, struct device *dev)
{
	struct firmware *f;
	osal_size n = 0;
	const void *p = osal_firmware(name, &n);
	*fw = NULL;
	if (!p)
		return -ENOENT;
	f = kzalloc_obj(*f);
	if (!f)
		return -ENOMEM;
	f->data = p;
	f->size = n;
	*fw = f;
	return 0;
}

void release_firmware(const struct firmware *f)
{
	kfree(f);
}

static struct {
	irq_handler_t h, t;
	void *d;
} irq_ctx; /* one card */

static osal_mutex *irq_m;
struct shim_irq_count shim_irq;
static struct delayed_work irq_look;
static long irq_last;
static int irq_quiet;
static long irq_seen;

static void irq_do(void)
{
	osal_mutex_lock(irq_m);
	if (irq_ctx.h && irq_ctx.h(0, irq_ctx.d) == IRQ_WAKE_THREAD && irq_ctx.t)
		irq_ctx.t(0, irq_ctx.d);
	osal_mutex_unlock(irq_m);
}

static void irq_run(void *x)
{
	__atomic_add_fetch(&shim_irq.irqs, 1, __ATOMIC_SEQ_CST);
	irq_do();
}

/* Every 10 ms, on the receive thread (the other queue may be waiting for the wiphy lock, whose
 * owner waits for the card). When no interrupt came for 50 ms, the handler is called all the same:
 * it reads what happened and switches the interrupts on again. found: the look before this one
 * brought something that no interrupt had announced */
static void irq_look_fn(struct work_struct *w)
{
	long n = READ_ONCE(shim_irq.irqs), work = READ_ONCE(shim_irq.work);
	if (!irq_ctx.h)
		return;
	if (irq_quiet >= 5 && n == irq_last && work != irq_seen)
		shim_irq.found++;
	if (n != irq_last) {
		irq_last = n;
		irq_quiet = 0;
	} else if (++irq_quiet >= 5 && shim_irq.look) {
		irq_seen = work;
		shim_irq.looks++;
		irq_do();
	}
	queue_delayed_work(
		napi_wq, &irq_look,
		msecs_to_jiffies(n > 100 ? 100 : 10)); /* once it is clear that they come: only a
							  safety net, twice a second */
}

int devm_request_threaded_irq(struct device *dev, unsigned irq, irq_handler_t h, irq_handler_t t,
			      unsigned long f, const char *n, void *d)
{
	irq_m = osal_mutex_new();
	if (!irq_m)
		return -ENOMEM;
	memset(&shim_irq, 0, sizeof(shim_irq));
	shim_irq.look = true;
	irq_last = irq_seen = 0;
	irq_quiet = 0;
	irq_ctx.t = t;
	irq_ctx.d = d;
	irq_ctx.h = h;
	if (!osal_pci_irq(dev->os, irq_run, NULL)) {
		irq_ctx.h = NULL;
		osal_mutex_free(irq_m);
		irq_m = NULL;
		return -EIO;
	}
	INIT_DELAYED_WORK(&irq_look, irq_look_fn);
	queue_delayed_work(napi_wq, &irq_look, msecs_to_jiffies(10));
	return 0;
}

void devm_free_irq(struct device *dev, unsigned irq, void *d)
{
	if (!irq_m)
		return;
	osal_pci_irq(dev->os, NULL, NULL);
	irq_ctx.h = NULL;
	cancel_delayed_work_sync(&irq_look);
	osal_mutex_free(irq_m);
	irq_m = NULL;
}

void shim_sync_irq(void)
{
	if (irq_m) {
		osal_mutex_lock(irq_m);
		osal_mutex_unlock(irq_m);
	}
} /* a handler that runs has ended */

/* ---- NAPI: polls on a thread of its own. state: 1 scheduled, 2 missed, 4 switched off ---- */
static void napi_run(struct work_struct *w)
{
	struct napi_struct *n = container_of(w, struct napi_struct, work);
	while (READ_ONCE(n->state) & 1)
		n->poll(n, n->weight);
}

void netif_napi_add(struct net_device *d, struct napi_struct *n,
		    int (*poll)(struct napi_struct *, int))
{
	n->dev = d;
	n->poll = poll;
	n->weight = NAPI_POLL_WEIGHT;
	n->state = 4;
	INIT_WORK(&n->work, napi_run);
}

void netif_napi_del(struct napi_struct *n)
{
	cancel_work_sync(&n->work);
}

void napi_enable(struct napi_struct *n)
{
	__atomic_store_n(&n->state, 0, __ATOMIC_SEQ_CST);
}

void napi_disable(struct napi_struct *n)
{
	__sync_fetch_and_or(&n->state, 4ul);
	napi_synchronize(n);
}

void napi_synchronize(struct napi_struct *n)
{
	if (napi_wq && osal_thread_id() == napi_wq->tid)
		return;
	while (READ_ONCE(n->state) & 1)
		osal_sleep_us(200);
}

bool napi_schedule(struct napi_struct *n)
{
	unsigned long o, v;
	do {
		o = READ_ONCE(n->state);
		if (o & 4)
			return false;
		v = o & 1 ? o | 2 : o | 1;
	} while (cmpxchg(&n->state, o, v) != o);
	if (o & 1)
		return false;
	queue_work(napi_wq, &n->work);
	return true;
}

bool napi_complete_done(struct napi_struct *n, int done)
{
	unsigned long o, v;
	do {
		o = READ_ONCE(n->state);
		v = o & 2 ? o & ~2ul : o & ~1ul;
	} while (cmpxchg(&n->state, o, v) != o);
	return !(o & 2);
}

bool shim_queue_rx_work(struct delayed_work *d, unsigned long delay)
{
	return napi_wq && queue_delayed_work(napi_wq, d, delay);
} /* on the receive thread */

struct net_device *alloc_netdev_dummy(int priv)
{
	struct net_device *d = osal_alloc(sizeof(*d) + priv + 16);
	if (d)
		d->priv = (u8 *)PTR_ALIGN(d + 1, 16);
	return d;
}

void free_netdev(struct net_device *d)
{
	kfree(d);
}

/* ---- packets ---- */
static struct sk_buff *
skb_make(unsigned n, unsigned pad) /* pad: zeros behind the end that nobody is told about */
{
	struct sk_buff *s = kzalloc_obj(*s);
	unsigned long long bus;
	if (!s)
		return NULL;
	n = ALIGN(max(n, 64u), 64u);
	s->head = osal_dma_alloc(n + pad, &bus);
	if (!s->head) {
		kfree(s);
		return NULL;
	}
	s->pad = pad;
	if (pad)
		memset(s->head + n, 0, pad);
	s->data = s->tail = s->head;
	s->end = s->head + n;
	s->truesize = n + sizeof(*s);
	atomic_set(&s->users, 1);
	return s;
}

struct sk_buff *alloc_skb(unsigned n, gfp_t g)
{
	return skb_make(n, 0);
}

/* For received frames. The driver reads the fixed fields of a management frame before anybody has
 * looked at the length; Linux gets away with it because struct skb_shared_info lies behind every
 * buffer. Here: 128 bytes of zeros. */
struct sk_buff *alloc_skb_pad(unsigned n)
{
	struct sk_buff *s = skb_make(n + 64, 128);
	if (napi_wq && osal_thread_id() == napi_wq->tid)
		shim_irq.work++;
	if (s)
		skb_reserve(s, 64);
	return s;
}

static void skb_mem_free(struct sk_buff *s)
{
	osal_dma_free(s->head, s->end - s->head + s->pad);
}

void kfree_skb(struct sk_buff *s)
{
	if (!s || atomic_dec_return(&s->users) > 0)
		return;
	if (s->destructor)
		s->destructor(s);
	skb_mem_free(s);
	kfree(s);
}

static void skb_bug(struct sk_buff *s, const char *w, unsigned n)
{
	printk_("BUG: ", "skb %s of %u: head room %ld, length %u, tail room %ld", w, n,
		(long)(s->data - s->head), s->len, (long)(s->end - s->tail));
}

void *skb_put(struct sk_buff *s, unsigned n)
{
	void *p = s->tail;
	if (n > s->end - s->tail) {
		skb_bug(s, "put", n);
		return p;
	}
	s->tail += n;
	s->len += n;
	return p;
}

void *skb_push(struct sk_buff *s, unsigned n)
{
	if (n > s->data - s->head) {
		skb_bug(s, "push", n);
		return s->data;
	}
	s->data -= n;
	s->len += n;
	return s->data;
}

void *skb_pull(struct sk_buff *s, unsigned n)
{
	if (n > s->len)
		return NULL;
	s->data += n;
	s->len -= n;
	return s->data;
}

void skb_trim(struct sk_buff *s, unsigned n)
{
	if (n < s->len) {
		s->len = n;
		s->tail = s->data + n;
	}
}

static int skb_grow(struct sk_buff *s, unsigned head, unsigned tail)
{
	unsigned long long bus;
	long hr = s->data - s->head, tr = s->end - s->tail;
	unsigned n = ALIGN((unsigned)hr + head + s->len + (unsigned)tr + tail, 64u);
	u8 *h = osal_dma_alloc(n, &bus);
	if (!h)
		return -ENOMEM;
	memcpy(h + head, s->head, s->tail - s->head);
	skb_mem_free(s);
	s->pad = 0;
	s->head = h;
	s->data = h + head + hr;
	s->tail = s->data + s->len;
	s->end = h + n;
	s->mac_header += head;
	s->network_header += head;
	s->transport_header += head;
	return 0;
}

int pskb_expand_head(struct sk_buff *s, int nh, int nt, gfp_t g)
{
	return skb_grow(s, nh, nt);
}

struct sk_buff *skb_expand_head(struct sk_buff *s, unsigned room)
{
	if (skb_headroom(s) >= room)
		return s;
	if (skb_grow(s, ALIGN(room - skb_headroom(s), 64u), 0)) {
		kfree_skb(s);
		return NULL;
	}
	return s;
}

struct sk_buff *skb_copy(const struct sk_buff *o, gfp_t g)
{
	struct sk_buff *s = alloc_skb(o->end - o->head, g);
	if (!s)
		return NULL;
	u8 *h = s->head, *e = s->end;
	*s = *o;
	s->next = s->prev = NULL;
	s->destructor = NULL;
	atomic_set(&s->users, 1);
	s->pad = 0;
	s->head = h;
	s->end = e;
	s->data = h + (o->data - o->head);
	s->tail = s->data + o->len;
	memcpy(h, o->head, o->tail - o->head);
	return s;
}

struct sk_buff *skb_clone(struct sk_buff *o, gfp_t g)
{
	return skb_copy(o, g);
}

void shim_poll_gave_up(const char *file, int line, const char *cond)
{
	static int n;
	const char *f = file;
	for (const char *p = file; *p; p++)
		if (*p == '/')
			f = p + 1;
	if (n++ < 500)
		printk_("", "gave up waiting at %s:%d for %s", f, line, cond);
}
