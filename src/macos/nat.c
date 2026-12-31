// SPDX-License-Identifier: GPL-2.0-only
/* The worker of the native driver: a thread that does what takes time (switching the card on,
 * scanning, joining) and tells the gate side (wcl.c) what came of it. The station's threads only
 * leave notes here, so no lock of the station is ever held while somebody waits for the gate, and
 * the other way round. */
#include <shim.h>
#include "wcl.h"
#include "../wlan/wlan.h"
#include "../wlan/crypto.h"
static struct nat *the; /* one card */
#define BATCH 8

struct gated {
	struct nat *n;
	int what, a;
	const struct nat_ev *e;
	const nu8 *p;
	nu32 len;
	const struct rtw_status *st;
};

enum {
	G_POWERED,
	G_OFF,
	G_EVENT,
	G_JOBS,
	G_BATCH,
	G_SCAN_END,
	G_CURRENT,
	G_TICK,
	G_ANEW,
	G_MOVED,
	G_CHANS
};

struct jobs {
	int want, leave, join, start, stop, scanning, joined, level;
	nu32 seq;
	struct rtw_try t;
	int quiet, nf;
	int nn;
	struct rtw_name names[RTW_NAMES];
	nu16 f[128];
};

static struct jobs *J(struct nat *n)
{
	return (void *)n->batch;
} /* the batch is free whenever jobs are fetched */

static void inside(void *x)
{
	struct gated *g = x;
	struct nat *n = g->n;
	struct jobs *j;
	switch (g->what) {
	case G_POWERED:
		if (g->a) {
			memcpy(n->ch, n->wch, sizeof(n->ch));
			n->nch = n->wnch;
			n->caps = n->wcaps;
		}
		wcl_powered(n, g->a);
		return;
	case G_CHANS:
		memcpy(n->ch, n->wch, sizeof(n->ch));
		n->nch = n->wnch;
		if (n->on)
			wcl_post(n, WM_COUNTRY, NULL, 0);
		return;
	case G_OFF:
		wcl_off(n);
		return;
	case G_EVENT:
		if (g->e->seq != n->seq)
			return;
		if (g->st && (n->joining || n->joined))
			n->st = *g->st;
		wcl_state(n, g->e, g->p, g->len);
		return;
	case G_ANEW:
		wcl_anew(n, g->a);
		return;
	case G_SCAN_END:
		wcl_scan_end(n, g->a);
		return;
	case G_TICK:
		wcl_tick(n);
		return;
	case G_MOVED:
		wcl_moved(n, g->p, g->len, g->st);
		return;
	case G_CURRENT:
		if (!n->joined || memcmp(((struct wm_bss *)g->p)->bssid, n->try_.bssid, 6))
			return;
		memcpy(n->bss, g->p, g->len);
		n->bss_len = g->len;
		n->st = *g->st;
		n->mended = g->st->mended;
		n->roams = g->st->roams;
		n->renewed[0] = g->st->renewed[0];
		n->renewed[1] = g->st->renewed[1];
		memcpy(n->air_country, g->st->country, 2);
		fallthrough;
	case G_BATCH:
		if (!n->on)
			return;
		if (g->what == G_CURRENT) {
			wcl_quality(n);
			return;
		} /* the description itself: WCL fetches it every 5 s (BSS_INFO) */
		for (int i = 0; i < n->batch_n; i++)
			wcl_post(n, WM_BSS, n->batch + i * NAT_BSS_MAX, n->batch_len[i]);
		return;
	case G_JOBS:
		j = J(n);
		j->want = n->want;
		j->level = n->level;
		j->leave = n->leave;
		j->join = n->join;
		j->start = n->sc.start;
		j->stop = n->sc.stop;
		j->seq = n->seq;
		j->scanning = n->scanning;
		j->joined = n->joined;
		if (n->join)
			j->t = n->try_;
		crypto_wipe(n->try_.key, 32);
		crypto_wipe(n->try_.pw, 64);
		n->try_.pw_len = 0;
		j->quiet = n->sc.quiet;
		j->nf = n->sc.nf;
		j->nn = n->sc.nn;
		memcpy(j->names, n->sc.names, sizeof(j->names));
		memcpy(j->f, n->sc.f, sizeof(j->f));
		n->leave = n->join = n->sc.start = n->sc.stop = 0;
		return;
	}
}

static void gate(struct nat *n, int what, int a, const struct nat_ev *e, const void *p, nu32 len,
		 const struct rtw_status *st)
{
	struct gated g = {n, what, a, e, p, len, st};
	n->os.gate(n->os.arg, inside, &g);
}

void nat_note(struct nat *n, int what, int a, int b, int c)
{
	osal_mutex_lock(n->el);
	if (n->ew - n->er < ARRAY_SIZE(n->ev))
		n->ev[n->ew++ % ARRAY_SIZE(n->ev)] = (struct nat_ev){
			what, a, b, c, what == NE_SCANNED ? n->scan_seq : n->ev_seq};
	else
		n->elost++;
	osal_mutex_unlock(n->el);
	n->os.wake(n->os.arg);
}

static bool next(struct nat *n, struct nat_ev *e)
{
	bool r;
	osal_mutex_lock(n->el);
	r = n->er != n->ew;
	if (r)
		*e = n->ev[n->er++ % ARRAY_SIZE(n->ev)];
	osal_mutex_unlock(n->el);
	return r;
}

static void h_state(int s, int why, int code)
{
	nat_note(the, NE_STATE, s, why, code);
}

static void h_scanned(int aborted)
{
	nat_note(the, NE_SCANNED, aborted, 0, 0);
}

static void h_anew(int error)
{
	nat_note(the, NE_ANEW, error, 0, 0);
}
static const struct portable_hooks hooks = {h_state, h_scanned, h_anew};

/* ---- networks: copied in small lots, because the station's list is locked meanwhile ---- */
/* A search of all channels while connected: most of its time goes to the 5 GHz channels where the
 * card may only listen (0.2 s each, with the way back to the network's own channel), and a click in
 * the Wi-Fi menu waits for its end. Without a country of its own the card may only listen on all 25
 * of them. So each search takes LISTEN of the common ones and LISTEN_RADAR of those shared with
 * radar, which few networks use: the ones not heard for the longest time; for the others macOS is
 * told again what the list still knows (it forgets after 60 s) */
#define LISTEN 5
#define LISTEN_RADAR 2

static int slot(int f)
{
	return f > 5000 && f < 5925 ? (f - 5000) / 5 : -1;
}

static int listen_only(const struct nat *n, int f)
{
	for (int i = 0; slot(f) >= 0 && i < n->wnch; i++)
		if (n->wch[i].freq == f)
			return n->wch[i].radar ? 2 : n->wch[i].passive;
	return 0;
}

static bool left_out(const struct nat *n, int f)
{
	for (int i = 0; i < n->nleft; i++)
		if (n->left[i] == f)
			return true;
	return false;
}

static void shorten(struct nat *n, struct jobs *j)
{
	int k = 0;
	bool few = j->nf <= 12; /* somebody wants to know about just these */
	n->nleft = n->nlistened = 0;
	for (int i = 0; i < j->nf; i++)
		if (listen_only(n, j->f[i]))
			n->left[n->nleft++] = j->f[i];
	for (int kind = 1; kind <= 2; kind++)
		for (int m = !j->joined || few ? 128 : kind == 2 ? LISTEN_RADAR : LISTEN; m;
		     m--) {
			int o = -1;
			for (int i = 0; i < n->nleft; i++)
				if (listen_only(n, n->left[i]) == kind &&
				    (o < 0 || n->heard[slot(n->left[i])] < n->heard[slot(n->left[o])]))
					o = i;
			if (o < 0)
				break;
			n->listened[n->nlistened++] = n->left[o];
			n->left[o] = n->left[--n->nleft];
		}
	for (int i = 0; i < j->nf; i++)
		if (!left_out(n, j->f[i]))
			j->f[k++] = j->f[i];
	j->nf = k;
}

struct walk {
	struct nat *n;
	int skip, seen, k;
	nu32 younger;
	const nu8 *only;
	bool more, end;
};

static void look(void *a, const struct rtw_bss *b)
{
	struct walk *w = a;
	if (w->seen++ < w->skip)
		return;
	if (w->k >= BATCH) {
		if (!w->more) {
			w->more = true;
			w->skip = w->seen - 1;
		}
		return;
	}
	if ((b->age_ms > w->younger && !(w->end && left_out(w->n, b->freq))) ||
	    b->ies_len > WM_IES_MAX || (w->only && memcmp(w->only, b->bssid, 6)))
		return;
	nu8 *p = w->n->batch + w->k * NAT_BSS_MAX;
	wcl_bss_msg((struct wm_bss *)p, b);
	w->n->batch_len[w->k++] = sizeof(struct wm_bss) + ((struct wm_bss *)p)->ies;
}

static void tell_networks(struct nat *n, bool end)
{
	nu64 now = n->os.ms(n->os.arg);
	struct walk w = {n, .younger = now - n->t_walk + 50, .end = end};
	n->t_walk = now;
	do {
		w.seen = w.k = 0;
		w.more = false;
		portable_walk(look, &w);
		n->batch_n = w.k;
		if (w.k)
			gate(n, G_BATCH, 0, NULL, NULL, 0, NULL);
	} while (w.more);
}

static nu32 one_network(struct nat *n, const nu8 *bssid)
{
	struct walk w = {n, .younger = ~0u, .only = bssid};
	portable_walk(look, &w);
	return w.k ? n->batch_len[0] : 0;
}

/* ---- the card ---- */
static int on(struct nat *n)
{
	int r;
	nu8 a[6];
	if (!n->open) {
		r = n->os.card(n->os.arg, 1);
		if (r)
			return r;
		n->open = 1;
	}
	portable_mac(a);
	if (memcmp(a, n->mac, 6)) {
		printk_("", "the card has another address than macOS was told; it stays off");
		return -EINVAL;
	}
	portable_hooks = &hooks;
	portable_limits(!(nat_can & CAN_WPA3), !(nat_can & CAN_HE), (nat_can & 7) != 7);
	r = portable_start();
	if (r) {
		portable_hooks = NULL;
		return r;
	}
	n->wnch = portable_chans(n->wch, ARRAY_SIZE(n->wch));
	portable_caps(&n->wcaps);
	n->t_walk = n->os.ms(n->os.arg);
	return 0;
}

static void off(struct nat *n)
{
	struct nat_ev e;
	gate(n, G_OFF, 0, NULL, NULL, 0, NULL);
	portable_hooks = NULL;
	if (portable_stop())
		printk_("", "the card did not switch itself off as it should");
	n->scan_running = 0;
	while (next(n, &e)) {
	}
}

/* the country of the access point opens and closes channels (reg_country in src/wlan/hw.c): macOS
 * gets the new list */
static void channels(struct nat *n)
{
	struct rtw_chan c[128];
	int k = portable_chans(c, ARRAY_SIZE(c));
	if (k == n->wnch && !memcmp(c, n->wch, k * sizeof(c[0])))
		return;
	printk_("", "other channels are allowed now: %d, before %d", k, n->wnch);
	memcpy(n->wch, c, k * sizeof(c[0]));
	n->wnch = k;
	gate(n, G_CHANS, 0, NULL, NULL, 0, NULL);
}

static void status(struct nat *n)
{
	static struct rtw_status t;
	nu32 len;
	nu8 b[6];
	portable_status(&t);
	if (t.state != WLAN_RUN)
		return;
	memcpy(b, t.bssid, 6);
	len = one_network(n, b);
	if (len) {
		gate(n, G_MOVED, 0, NULL, n->batch, len, &t);
		gate(n, G_CURRENT, 0, NULL, n->batch, len, &t);
	}
}

/* ---- the Mac sleeps. The radio goes off as when the user switches it off (Apple's Wi-Fi logic
 * hears "not available", and so ignores the sleep itself), and the card is given back completely:
 * nothing of it is trusted afterwards. Awake again = the card is opened as at a start of macOS, and
 * "available" makes airportd join by itself. When is it awake? Word from the power management
 * (NS_AWAKE), with the interface's power back or 5 s later; or the power is back and airportd
 * switches the radio on. If no word comes: 60 s after a sleep that never came, 10 minutes after the
 * power is back (longer than any short wake in the dark, for which the radio stays off) ---- */
void nat_sleep(struct nat *n, int what)
{
	nu64 now = n->os.ms(n->os.arg);
	osal_mutex_lock(n->el);
	switch (what) {
	case NS_TREE_DOWN:
		n->tree = 0;
		n->went = 1;
		fallthrough; /* never without the card being off, even if nobody said that a sleep
				comes */
	case NS_SLEEP:
		n->t_nap = now;
		n->word = n->hint = 0;
		if (!n->nap) {
			n->napped = 0;
			n->went = what == NS_TREE_DOWN;
			n->nap = 1;
		}
		break;
	case NS_TREE_UP:
		n->tree = 1;
		n->t_tree = now;
		break;
	case NS_AWAKE:
		if (n->nap && !n->word) {
			n->word = 1;
			n->t_word = now;
		}
		break;
	}
	osal_mutex_unlock(n->el);
	n->os.wake(n->os.arg);
}

static int nap(struct nat *n) /* 0: awake; else how long to wait */
{
	nu64 now;
	bool up;
	if (!n->napped) {
		if (n->on)
			off(n);
		if (n->open) {
			n->open = 0;
			n->os.card(n->os.arg, 0);
		}
		n->naps++;
		printk_("", "asleep, the card is given back");
		n->napped = 1;
	}
	osal_mutex_lock(n->el);
	now = n->os.ms(n->os.arg);
	up = n->tree && (n->word || (n->went && n->hint) ||
			 (n->went ? now - n->t_tree > 600000 : now - n->t_nap > 60000));
	if (n->word && now - n->t_word > 5000)
		up = true;
	if (up) {
		printk_("", "awake (%s)",
			n->word   ? "told"
			: n->hint ? "airportd switches on"
				  : "nobody said so");
		n->nap = n->napped = n->word = n->went = n->hint = 0;
		n->t_awake = now;
	}
	osal_mutex_unlock(n->el);
	return up ? 0 : 1000;
}

int nat_run(struct nat *n)
{
	struct nat_ev e;
	struct jobs j;
	int r, wait = 60000;
	bool is;
	BUILD_BUG_ON(sizeof(struct jobs) > NAT_BSS_MAX);
	the = n;
	if (n->nap && (r = nap(n)))
		return r;
	while (next(n, &e))
		switch (e.what) {
		case NE_STATE: {
			if (e.b == WHY_MOVED) {
				status(n);
				break;
			}
			nu32 len = 0;
			struct rtw_status *t = NULL;
			if (e.a >= WLAN_KEYS) {
				t = (void *)(n->batch + NAT_BSS_MAX);
				BUILD_BUG_ON(sizeof(*t) > NAT_BSS_MAX);
				portable_status(t);
				nu8 b[6];
				memcpy(b, t->bssid, 6);
				len = one_network(n, b);
			}
			gate(n, G_EVENT, 0, &e, n->batch, len, t);
			break;
		}
		case NE_SCANNED:
			if (n->scan_running && e.seq == n->scan_seq) {
				n->scan_running = 0;
				if (!e.a)
					for (int i = 0; i < n->nlistened; i++)
						n->heard[slot(n->listened[i])] =
							n->os.ms(n->os.arg);
				tell_networks(n, true);
				gate(n, G_SCAN_END, e.a ? (int)NABORTED : 0, NULL, NULL, 0, NULL);
			}
			break;
		case NE_ANEW:
			n->scan_running = 0;
			if (e.a) {
				portable_hooks = NULL;
				portable_stop();
			}
			gate(n, G_ANEW, e.a, NULL, NULL, 0, NULL);
			break;
		}
	gate(n, G_JOBS, 0, NULL, NULL, 0, NULL);
	j = *J(n);
	crypto_wipe(n->batch, sizeof(j));
	is = n->on;
	if (!j.want && is) {
		off(n);
		crypto_wipe(&j, sizeof(j));
		return 0;
	}
	if (j.want && !is) {
		r = on(n);
		if (r == -EAGAIN && n->os.ms(n->os.arg) - n->t_awake < 10000) {
			crypto_wipe(&j, sizeof(j));
			return 300;
		} /* macOS has not given the card its address back yet */
		if (r)
			printk_("", "the radio cannot be switched on: %d", r);
		gate(n, G_POWERED, !r, NULL, NULL, 0, NULL);
		crypto_wipe(&j, sizeof(j));
		return 0;
	}
	if (!is) {
		crypto_wipe(&j, sizeof(j));
		return wait;
	}
	if ((j.stop || j.start) && n->scan_running) {
		portable_abort();
		n->scan_running = 0;
	}
	if (j.leave) {
		portable_leave();
		osal_mutex_lock(n->el);
		n->ev_seq = j.seq;
		osal_mutex_unlock(n->el);
	}
	if (j.join) {
		osal_mutex_lock(n->el);
		n->ev_seq = j.seq;
		osal_mutex_unlock(n->el);
		r = portable_try(&j.t);
		if (r) {
			printk_("", "the join could not begin: %d", r);
			nat_note(n, NE_STATE, WLAN_IDLE, WHY_CARD, 0);
		}
	}
	crypto_wipe(&j.t, sizeof(j.t));
	if (j.start) {
		osal_mutex_lock(n->el);
		n->scan_seq++;
		osal_mutex_unlock(n->el);
		shorten(n, &j);
		r = portable_scan_on(j.names, j.nn, j.quiet, j.f, j.nf);
		if (r) {
			printk_("", "the scan was refused: %d", r);
			gate(n, G_SCAN_END, r == -EBUSY ? (int)NBUSY : (int)NERR, NULL, NULL, 0,
			     NULL);
		} else {
			n->scan_running = 1;
			n->t_walk = n->os.ms(n->os.arg);
		}
	}
	gate(n, G_TICK, 0, NULL, NULL, 0, NULL);
	nu64 now = n->os.ms(n->os.arg);
	portable_ps(nat_power == 1 || nat_power == 2             ? nat_power
		    : nat_power == 3 && n->os.battery(n->os.arg) ? 2
								 : 0);
	if (n->scan_running) {
		if (now - n->t_walk > 700)
			tell_networks(n, false);
		wait = 300;
	}
	if (n->joining)
		wait = 200;
	if (now - n->t_chans >= 2000) {
		n->t_chans = now;
		channels(n);
	}
	if (n->joined || n->joining)
		n->t_left = now;
	else if (now - n->t_left < 6000)
		wait = min(wait, 2100); /* its country goes with the network */
	if (n->joined) {
		if (now - n->t_status >= 2000) {
			n->t_status = now;
			status(n);
		}
		wait = min(wait, 2000);
	}
	return wait;
}

/* Wi-Fi 6 and 6 GHz pass the tests here, but nobody has seen them on the air yet */
int nat_power, nat_can = CAN_WPA3;

int nat_init(struct nat *n, const struct nat_os *os, int level, const nu8 *mac)
{
	memset(n, 0, sizeof(*n));
	n->os = *os;
	n->level = level;
	n->tree = 1;
	memcpy(n->mac, mac, 6);
	if (!wcl_mac_ok(mac))
		return -EINVAL;
	n->batch = osal_alloc(BATCH * NAT_BSS_MAX);
	n->el = osal_mutex_new();
	if (n->batch && n->el)
		return 0;
	nat_free(n);
	return -ENOMEM; /* not a spin lock of the Linux layer: those end with shim_stop, this one
			   lives longer than the card is open */
}

void nat_end(struct nat *n)
{
	if (n->on)
		off(n);
	portable_hooks = NULL;
	if (n->open) {
		n->open = 0;
		n->os.card(n->os.arg, 0);
	}
}

void nat_free(struct nat *n)
{
	osal_free(n->batch);
	n->batch = NULL;
	if (n->el)
		osal_mutex_free(n->el);
	n->el = NULL;
	crypto_wipe(&n->try_, sizeof(n->try_));
}
