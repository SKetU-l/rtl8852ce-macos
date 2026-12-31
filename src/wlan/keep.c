// SPDX-License-Identifier: GPL-2.0-only
/* Keeps a connection: joins, joins again when the network was lost, starts the card anew after an
 * error of its firmware. Above it: the network interface. Everything runs with the wiphy lock, most
 * of it from the wiphy worker. The key (PMK) lives here as long as the connection is wanted and is
 * wiped then. */
#include "wlan.h"
#include "crypto.h"

static void later(struct keep *k, unsigned ms)
{
	wiphy_delayed_work_queue(k->w->hw.wiphy, &k->step, msecs_to_jiffies(ms));
}

static unsigned pause_ms(int tries)
{
	static const unsigned t[] = {100, 1000, 3000, 10000};
	return tries < 4 ? t[tries] : 30000;
}

static void forget(struct keep *k)
{
	k->want = k->mend = k->roam = k->back = false;
	crypto_wipe(&k->j, sizeof(k->j));
	auth_forget_all(k->w);
}

static void set_link(struct keep *k, bool up)
{
	if (k->up == up)
		return;
	k->up = up;
	k->since = osal_ns();
	if (up) {
		k->was_up = true;
		k->tries = k->keyfails = k->lows = 0;
		if (k->once)
			wiphy_delayed_work_queue(k->w->hw.wiphy, &k->look, msecs_to_jiffies(2000));
	}
	if (k->ops.link)
		k->ops.link(k->ops.arg, up);
}

/* ---- a short break of a connection that macOS holds (keep_try) ----
 * Thrown out, lost for a moment, or the access point changes its channel: the same access point is
 * joined again at once, with the key we still have, and the side above hears nothing of it. If that
 * does not succeed within MEND_MS, or the breaks follow one another, it is told what happened
 * first; macOS then looks around by itself. */
#define MEND_MS 5000

static bool mendable(struct keep *k, enum wlan_state s, enum wlan_why why)
{
	u64 now = osal_ns();
	if (!k->once || !k->want || !k->was_up || !k->up || s != WLAN_IDLE || k->w->broken ||
	    !(why == WHY_SENT_AWAY || why == WHY_LOST || why == WHY_KEYS || why == WHY_MOVED))
		return false;
	if (why == WHY_MOVED)
		return true; /* an orderly move is no sign of trouble */
	if (now - k->mend_last > 60000000000ull)
		k->mend_quick = 0;
	return ++k->mend_quick <= 3;
}

static void mend_end(struct keep *k) /* not to be had: now the side above hears it */
{
	struct wlan_try_end e = k->mend_for;
	printk_("", "the connection could not be mended in %llu ms: reason %d, code %u",
		(osal_ns() - k->mend_t) / 1000000, e.why, e.code);
	k->why = e.why;
	k->code = e.code;
	forget(k);
	if (k->ops.state)
		k->ops.state(k->ops.arg, WLAN_IDLE, e.why, e.code);
}

static void mend_step(struct keep *k)
{
	struct wlan *w = k->w;
	int r;
	u16 f;
	if (w->state != WLAN_IDLE || w->scanning)
		return; /* the end of a scan calls again */
	if (k->fresh) {
		k->fresh = false;
		f = k->back || (k->mend_for.why == WHY_SENT_AWAY && !k->scanned)
			    ? 1
			    : scan_heard_on(w, k->j.bssid, k->scanned ?: k->mend_t);
		if (f > 1 && f != k->mend_freq[0] && f != k->mend_freq[1])
			f = 0;
		k->back = false;
		if (f) {
			r = wlan_connect(w, &k->j);
			if (!r)
				return;
			if (r != -ENOENT) {
				mend_end(k);
				return;
			}
		}
	}
	if (osal_ns() > k->mend_until) {
		mend_end(k);
		return;
	}
	k->scanned = osal_ns();
	r = k->mend_freq[0] ? scan_go(w, k->j.ssid, k->j.ssid_len, WSCAN_6GHZ, k->mend_freq,
				      k->mend_freq[1] ? 2 : 1)
			    : -ENODEV;
	if (!r)
		k->mend_scan = true;
	else if (r == -EBUSY)
		later(k, 200);
	else
		mend_end(k);
}

static void mend_begin(struct keep *k, enum wlan_why why, u16 code)
{
	k->mend = true;
	k->mend_t = osal_ns();
	k->mend_until = k->mend_t + MEND_MS * 1000000ull;
	k->mend_for = (struct wlan_try_end){why == WHY_MOVED ? WHY_LOST : why, code};
	k->mend_freq[0] = scan_heard_on(k->w, k->j.bssid, 0);
	k->mend_freq[1] = 0;
	if (why == WHY_MOVED) {
		k->mend_freq[1] = k->mend_freq[0];
		k->mend_freq[0] = k->w->csa_freq;
	}
	k->scanned = 0;
	k->mend_scan = false;
	k->fresh = why == WHY_SENT_AWAY;
	set_link(k, false);
	printk_("", "a break (reason %d, code %u): joining again", why, code);
	later(k, why == WHY_SENT_AWAY ? 50 : 0);
}

/* ---- over to another access point of the same network (roaming). The numbers are those Apple
 * gives for a Mac: it looks around below -75 dBm and goes over to one that is 12 dB better.
 * Besides, from 2.4 GHz back to a faster band as soon as that is strong there. The old connection
 * is given up only when the new one was heard a moment ago; if the new one does not take us, we go
 * back. The side above hears of it when it is done ---- */
#define ROAM_LOW -75
#define ROAM_GAIN 12
#define ROAM_FAST                                                                                \
	-65 /* 5 GHz this strong is better than any 2.4 GHz; 10 dB above ROAM_LOW, so that we do \
	       not go to and fro */
int keep_roaming = 1;

struct pick {
	struct keep *k;
	int now, best, sig;
	bool low, two, force, found;
	u8 bssid[6];
	u16 freq;
};

static bool fits(const struct keep *k, const struct wlan_net *n)
{
	bool mfp;
	return k->j.has_pmk || k->j.pw_len ? n->has_rsn && wlan_akm(&n->rsn, &k->j, n->band, &mfp)
					   : !n->privacy && n->band != NL80211_BAND_6GHZ;
}

static void pick(void *a, const struct wlan_net *n)
{
	struct pick *p = a;
	struct keep *k = p->k;
	int i, s = n->signal, v = s + (n->band != NL80211_BAND_2GHZ && s > -72 ? 20 : 0);
	if (n->ssid_len != k->j.ssid_len || memcmp(n->ssid, k->j.ssid, n->ssid_len) || !fits(k, n))
		return;
	for (i = 0; i < k->nch && k->ch[i] != n->freq; i++) {
	}
	if (i == k->nch && i < ARRAY_SIZE(k->ch))
		k->ch[k->nch++] = n->freq;
	if (ether_addr_equal(n->bssid, k->w->bssid) || n->age_ms > 15000 ||
	    (n->failed && !p->force) ||
	    !(p->force || (p->low && s >= p->now + ROAM_GAIN) ||
	      (p->two && n->band != NL80211_BAND_2GHZ && s >= ROAM_FAST)) ||
	    (p->found && v <= p->best))
		return;
	p->found = true;
	p->best = v;
	p->sig = s;
	p->freq = n->freq;
	ether_addr_copy(p->bssid, n->bssid);
}

static void roam_back(struct keep *k, enum wlan_why why, u16 code)
{
	printk_("", "the other access point did not take us (reason %d, code %u): back", why, code);
	k->roam = false;
	scan_failed(k->w, k->j.bssid);
	ether_addr_copy(k->j.bssid, k->from);
	k->j.re = false;
	k->roam_wait = 60000;
	k->roam_next = osal_ns() + 60000000000ull;
	k->mend_until = osal_ns() + MEND_MS * 1000000ull;
	k->back = k->fresh = true;
	later(k, 0);
}

static void look(struct wiphy *wiphy, struct wiphy_work *wk)
{
	struct keep *k = container_of(wk, struct keep, look.work);
	struct wlan *w = k->w;
	u64 now = osal_ns();
	struct pick p = {k};
	int s, r, n;
	if (!k->on || !k->up || !k->want || !k->once)
		return;
	wiphy_delayed_work_queue(wiphy, &k->look, msecs_to_jiffies(2000));
	if (k->mend || w->state != WLAN_RUN || w->scanning || w->csa || !keep_roaming ||
	    !(s = k->ops.signal ? k->ops.signal(k->ops.arg) : 0))
		return;
	p.now = s;
	p.force = keep_roaming == 2;
	p.low = s < ROAM_LOW;
	p.two = w->ap->band == NL80211_BAND_2GHZ;
	k->lows = p.low ? k->lows + 1 : 0;
	if (!p.force) {
		if (now - k->since < 20000000000ull || (p.low && k->lows < 3))
			return;
		if (!p.low && !(p.two && s > -60)) {
			k->roam_wait = 0;
			k->roam_n = 0;
			return;
		}
	}
	wlan_networks(w, pick, &p);
	if (p.found) {
		printk_("", "over to another access point: %d MHz, %d dBm; now %d MHz, %d dBm",
			p.freq, p.sig, w->ap->freq, s);
		keep_roaming = 1;
		k->forced = false;
		k->roam_n = 0;
		ether_addr_copy(k->from, w->bssid);
		k->from_f = w->ap->freq;
		k->mend = k->roam = true;
		k->mend_scan = k->back = k->fresh = false;
		k->scanned = 0;
		k->mend_t = now;
		k->mend_until = now + MEND_MS * 1000000ull;
		k->mend_for = (struct wlan_try_end){WHY_LOST, 0};
		k->mend_freq[0] = k->from_f;
		k->mend_freq[1] = 0;
		set_link(k, false);
		ether_addr_copy(k->j.bssid, p.bssid);
		k->j.has_bssid = k->j.re = true;
		ether_addr_copy(k->j.from, k->from);
		r = wlan_connect(w, &k->j);
		if (r)
			roam_back(k, WHY_CARD, -r);
		return;
	}
	if (p.force && k->forced) {
		printk_("", "no other access point of this network is here");
		keep_roaming = 1;
		k->forced = false;
		return;
	}
	if (!p.force && now < k->roam_next && !(p.low && s < k->roam_sig - 6))
		return;
	if (!p.low && !p.force && k->nch < 2 && k->roam_n >= 2)
		return; /* nothing on a faster band, looked for twice */
	k->roam_sig = s;
	k->roam_wait = p.low ? clamp(k->roam_wait * 2, 10000u, 300000u) : 300000;
	k->roam_next = now + k->roam_wait * 1000000ull;
	n = p.force || k->nch < 2 || k->roam_n % 3 == 2 ? 0 : k->nch;
	k->roam_n++; /* where the network was heard before; every third time everywhere */
	k->roam_scan = true;
	r = scan_go(w, k->j.ssid, k->j.ssid_len, WSCAN_6GHZ, k->ch, n);
	if (r)
		k->roam_scan = false;
	else
		k->forced = p.force;
}

void keep_scan_free(struct keep *k)
{
	struct wiphy *wiphy = k->w->hw.wiphy;
	wiphy_lock(wiphy);
	if (k->roam_scan && k->w->scanning)
		scan_end(k->w);
	wiphy_unlock(wiphy);
}

static void mending(struct keep *k, enum wlan_state s, enum wlan_why why, u16 code)
{
	if (why == WHY_ASKED)
		return; /* our own leaving of the old access point */
	if (s == WLAN_RUN && k->roam) {
		k->mend = k->roam = k->j.re = false;
		k->roams++;
		k->roam_wait = 0;
		k->roam_next = 0;
		set_link(k, true);
		printk_("", "at the other access point after %llu ms",
			(osal_ns() - k->mend_t) / 1000000);
		if (k->ops.state)
			k->ops.state(k->ops.arg, WLAN_RUN, WHY_MOVED, 0);
		return;
	}
	if (s == WLAN_RUN) {
		k->mend = false;
		k->mended++;
		k->mend_last = osal_ns();
		set_link(k, true);
		printk_("", "mended after %llu ms", (k->mend_last - k->mend_t) / 1000000);
		return;
	}
	if (s > WLAN_IDLE || why == WHY_NONE)
		return;
	if (k->w->broken) {
		forget(k);
		if (k->ops.state)
			k->ops.state(k->ops.arg, s, WHY_CARD, 0);
		later(k, 0);
		return;
	}
	if (s == WLAN_IDLE && k->roam) {
		roam_back(k, why, code);
		return;
	}
	if (s != WLAN_IDLE || why == WHY_AUTH_REFUSED || why == WHY_ASSOC_REFUSED ||
	    why == WHY_KEYS || osal_ns() > k->mend_until) {
		mend_end(k);
		return;
	}
	k->fresh = false;
	later(k, 200);
}

static void ev_state(void *a, enum wlan_state s, enum wlan_why why, u16 code)
{
	struct keep *k = a;
	if (k->mend) {
		mending(k, s, why, code);
		return;
	}
	if (mendable(k, s, why)) {
		mend_begin(k, why, code);
		return;
	}
	set_link(k, s == WLAN_RUN);
	if (s > WLAN_IDLE || why == WHY_NONE) {
		if (k->ops.state)
			k->ops.state(k->ops.arg, s, why, code);
		return;
	}
	k->why = why;
	k->code = code;
	if (k->once)
		forget(k);
	if (k->ops.state)
		k->ops.state(k->ops.arg, s, why, code);
	if (k->w->broken) {
		later(k, 0);
		return;
	}
	if (s != WLAN_IDLE || why == WHY_ASKED || !k->want)
		return;
	printk_("", "the connection ended: reason %d, code %u", why, code);
	if (why == WHY_KEYS && !k->was_up && ++k->keyfails >= 3) {
		printk_("", "the password does not fit; given up");
		forget(k);
		return;
	} /* never with a password that worked before */
	k->fresh = why == WHY_KEYS;
	later(k, pause_ms(k->tries++));
}

static void ev_scan(void *a, bool aborted)
{
	struct keep *k = a;
	if (k->roam_scan) {
		k->roam_scan = false;
		if (k->up && !k->mend && !aborted)
			wiphy_delayed_work_queue(k->w->hw.wiphy, &k->look, 0);
		return;
	}
	if (k->mend) {
		bool own = k->mend_scan;
		k->mend_scan = false;
		k->fresh = true;
		if (!own) {
			k->scanned = 0;
			if (k->ops.scanned)
				k->ops.scanned(k->ops.arg, aborted);
		}
		later(k, own ? 0 : 50);
		return;
	}
	if (!aborted) {
		k->fresh = true;
		k->scanned = osal_ns();
	}
	if (k->ops.scanned)
		k->ops.scanned(k->ops.arg, aborted);
	if (k->want && !k->up)
		later(k, aborted ? 1000 : 0);
}

static void ev_rx(void *a, struct sk_buff *s)
{
	struct keep *k = a;
	k->rx_frames++;
	k->rx_bytes += s->len;
	k->ops.rx(k->ops.arg, s);
}

static void ev_room(void *a)
{
	struct keep *k = a;
	if (k->ops.room)
		k->ops.room(k->ops.arg);
}

static int start(struct keep *k)
{
	struct wlan_events ev = {k, ev_scan, ev_state, ev_rx, ev_room};
	return wlan_up(k->w, &ev);
}

static void step(struct wiphy *wiphy, struct wiphy_work *wk)
{
	struct keep *k = container_of(wk, struct keep, step.work);
	struct wlan *w = k->w;
	int r;
	if (!k->on)
		return;
	if (w->broken || !w->active) {
		wlan_down(w);
		r = start(k);
		k->restarts++;
		printk_("", "the card was started anew (%d. time): %d", k->restarts, r);
		if (r) {
			if (++k->failed < 5)
				later(k, 5000);
			else {
				printk_("", "given up: the card does not start any more");
				if (k->ops.anew)
					k->ops.anew(k->ops.arg, r);
			}
			return;
		}
		k->failed = 0;
		if (w->ops->reconfig_complete)
			w->ops->reconfig_complete(&w->hw, IEEE80211_RECONFIG_TYPE_RESTART);
		k->fresh = false;
		if (k->ops.anew)
			k->ops.anew(k->ops.arg, 0);
	}
	if (k->mend) {
		mend_step(k);
		return;
	}
	if (!k->want || w->state != WLAN_IDLE || w->scanning)
		return; /* the end of a scan calls again */
	if (k->fresh) {
		k->fresh = false;
		r = wlan_connect(w, &k->j);
		if (!r)
			return;
		k->error = r;
		if (r != -ENOENT)
			printk_("", "the network cannot be joined: %d", r);
		if (k->once && (r != -ENOENT || k->tries)) {
			k->why = r == -ENOENT ? WHY_NO_ANSWER : WHY_CARD;
			forget(k);
			if (k->ops.state)
				k->ops.state(k->ops.arg, WLAN_IDLE, k->why, 0);
			return;
		}
	} else {
		r = scan_start(w, k->j.ssid, k->j.ssid_len, WSCAN_6GHZ);
		if (!r)
			return;
	}
	later(k, pause_ms(k->tries++));
}

int keep_up(struct keep *k, struct wlan *w, const struct keep_ops *ops)
{
	int r;
	memset(k, 0, sizeof(*k));
	k->w = w;
	k->ops = *ops;
	wiphy_delayed_work_init(&k->step, step);
	wiphy_delayed_work_init(&k->look, look);
	r = start(k);
	if (!r)
		k->on = true;
	return r;
}

void keep_down(struct keep *k)
{
	struct wiphy *wiphy = k->w->hw.wiphy;
	wiphy_lock(wiphy);
	k->on = false;
	forget(k);
	wiphy_delayed_work_cancel(wiphy, &k->look);
	wiphy_delayed_work_cancel(wiphy, &k->step);
	wlan_down(k->w);
	wiphy_delayed_work_cancel(wiphy, &k->step);
	wiphy_unlock(wiphy);
}

static int want(struct keep *k, const struct wlan_join *j, bool once)
{
	struct wiphy *wiphy = k->w->hw.wiphy;
	int r = 0;
	if (!j->ssid_len || j->ssid_len > 32)
		return -EINVAL;
	wiphy_lock(wiphy);
	if (!k->on)
		r = -ENETDOWN;
	else {
		k->want = k->mend = k->roam = k->back = false;
		k->nch = k->roam_n = 0;
		k->forced = false;
		k->roam_wait = 0;
		k->roam_next = 0;
		k->mend_quick = 0;
		k->once = once;
		sta_stop(k->w, WHY_ASKED, 0, true);
		k->j = *j;
		k->want = true;
		k->was_up = false;
		k->tries = k->keyfails = 0;
		k->error = 0;
		k->why = 0;
		k->code = 0;
		k->fresh = once || (k->scanned && osal_ns() - k->scanned < 20000000000ull);
		later(k, 0);
	}
	wiphy_unlock(wiphy);
	return r;
}

int keep_join(struct keep *k, const struct wlan_join *j)
{
	return want(k, j, false);
}

int keep_try(struct keep *k, const struct wlan_join *j)
{
	return want(k, j, true);
}

void keep_leave(struct keep *k)
{
	struct wiphy *wiphy = k->w->hw.wiphy;
	wiphy_lock(wiphy);
	forget(k);
	sta_stop(k->w, WHY_ASKED, 0, true);
	wiphy_unlock(wiphy);
}
