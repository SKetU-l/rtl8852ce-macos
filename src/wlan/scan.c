// SPDX-License-Identifier: GPL-2.0-only
/* Scanning, and the list of networks around us. */
#include "wlan.h"

struct ieee80211_channel *ieee80211_get_channel_khz(struct wiphy *wiphy, u32 khz)
{
	for (int b = 0; b < NUM_NL80211_BANDS; b++) {
		struct ieee80211_supported_band *s = wiphy->bands[b];
		for (int i = 0; s && i < s->n_channels; i++)
			if (ieee80211_channel_to_khz(&s->channels[i]) == khz)
				return &s->channels[i];
	}
	return NULL;
}

static void drop(struct wlan *w, struct wbss *x)
{
	list_del(&x->l);
	w->nbss--;
	kfree(x->ies);
	kfree(x);
}

void scan_flush(struct wlan *w)
{
	struct wbss *x, *t;
	spin_lock(&w->l);
	list_for_each_entry_safe (x, t, &w->bss, l)
		drop(w, x);
	spin_unlock(&w->l);
}

static bool hidden(const struct wel *s)
{
	if (!s->d)
		return true;
	for (int i = 0; i < s->n; i++)
		if (s->d[i])
			return false;
	return true;
}

/* a beacon or probe response, from anybody; already known to be 36 bytes or more */
void scan_beacon(struct wlan *w, struct sk_buff *skb, const struct ieee80211_rx_status *st)
{
	const struct ieee80211_mgmt *m = (const void *)skb->data;
	const u8 *ie = m->u.beacon.variable;
	size_t n = skb->len - offsetof(struct ieee80211_mgmt, u.beacon.variable);
	bool probed = ieee80211_is_probe_resp(m->frame_control);
	struct ieee80211_channel *ch = ieee80211_get_channel(w->hw.wiphy, st->freq);
	int c;
	if (!ch || ch->flags & IEEE80211_CHAN_DISABLED || is_multicast_ether_addr(m->bssid) ||
	    is_zero_ether_addr(m->bssid) || !ether_addr_equal(m->bssid, m->sa))
		return;
	c = cfg80211_get_ies_channel_number(ie, n, ch->band);
	if (c >= 0) {
		struct ieee80211_channel *o = ieee80211_get_channel(
			w->hw.wiphy, ieee80211_channel_to_frequency(c, ch->band));
		if (!o || o->flags & IEEE80211_CHAN_DISABLED)
			return;
		ch = o;
	} /* heard on the neighbour channel */
	else if (ch->band == NL80211_BAND_6GHZ)
		return; /* there every beacon names its channel; without it this is one from another
			   band, handled after the card had moved on in a scan */
	if (!(m->u.beacon.capab_info & cpu_to_le16(WLAN_CAPABILITY_ESS)))
		return;
	{
		struct wheard h = {.bssid = m->bssid,
				   .ie = ie,
				   .n = n,
				   .ch = ch,
				   .tsf = le64_to_cpu(m->u.beacon.timestamp),
				   .interval = le16_to_cpu(m->u.beacon.beacon_int),
				   .cap = le16_to_cpu(m->u.beacon.capab_info),
				   .signal = st->signal,
				   .probed = probed};
		scan_note(w, &h);
		multi_bssid(w, &h);
	}
}

void scan_note(struct wlan *w, const struct wheard *h)
{
	struct wlan_elems e;
	bool hid;
	struct wbss *x, *old = NULL;
	struct cfg80211_bss_ies *ies;
	wlan_elems(h->ie, h->n, &e);
	hid = hidden(&e.ssid);
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l)
		if (ether_addr_equal(x->b.bssid, h->bssid) && x->band == h->ch->band) {
			old = x;
			break;
		}
	x = old;
	if (!x) {
		if (w->nbss >= WBSS_MAX) {
			struct wbss *y, *o = NULL;
			list_for_each_entry (y, &w->bss, l)
				if (!o || y->seen < o->seen)
					o = y;
			drop(w, o);
		}
		x = kzalloc_obj(*x);
		if (!x)
			goto out;
		ether_addr_copy(x->b.bssid, h->bssid);
		x->band = h->ch->band;
		list_add_tail(&x->l, &w->bss);
		w->nbss++;
	}
	if (!hid || !x->ies ||
	    (!x->ssid_len && !x->probed)) { /* a hidden network's beacon does not replace the answer
					       with its name */
		ies = osal_alloc(sizeof(*ies) + h->n);
		if (!ies) {
			if (!x->ies)
				drop(w, x);
			goto out;
		}
		ies->len = h->n;
		ies->tsf = h->tsf;
		ies->from_beacon = !h->probed;
		memcpy(ies->data, h->ie, h->n);
		kfree(x->ies);
		x->ies = ies;
		x->b.ies = ies;
		x->probed = h->probed;
		if (h->probed)
			x->b.proberesp_ies = ies, x->b.beacon_ies = NULL;
		else
			x->b.beacon_ies = ies, x->b.proberesp_ies = NULL;
		if (!hid) {
			x->ssid_len = e.ssid.n;
			memcpy(x->ssid, e.ssid.d, e.ssid.n);
		}
	}
	x->from_other = h->from;
	if (h->from)
		ether_addr_copy(x->from, h->from);
	x->index = h->index;
	x->most = h->most;
	x->b.channel = h->ch;
	x->freq = h->ch->center_freq;
	x->b.signal = h->signal * 100;
	x->b.beacon_interval = h->interval;
	x->b.capability = h->cap;
	x->seen = osal_ns();
out:
	spin_unlock(&w->l);
}

void cfg80211_bss_iter(struct wiphy *wiphy, struct cfg80211_chan_def *d,
		       void (*it)(struct wiphy *, struct cfg80211_bss *, void *), void *arg)
{
	struct wlan *w = wiphy_wlan(wiphy);
	struct wbss *x;
	int width = d ? (d->width == NL80211_CHAN_WIDTH_160  ? 80
			 : d->width == NL80211_CHAN_WIDTH_80 ? 40
			 : d->width == NL80211_CHAN_WIDTH_40 ? 20
							     : 10)
		      : 0;
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l)
		if (x->ies && (!d || abs((int)x->freq - (int)d->center_freq1) <= width))
			it(wiphy, &x->b, arg);
	spin_unlock(&w->l);
}

static void describe(const struct wbss *x, struct wlan_net *n)
{
	struct wlan_elems e;
	memset(n, 0, sizeof(*n));
	wlan_elems(x->ies->data, x->ies->len, &e);
	ether_addr_copy(n->bssid, x->b.bssid);
	memcpy(n->ssid, x->ssid, 32);
	n->ssid_len = x->ssid_len;
	n->freq = x->freq;
	n->band = x->band;
	n->signal = x->b.signal / 100;
	n->beacon_int = x->b.beacon_interval;
	n->cap = x->b.capability;
	n->privacy = n->cap & WLAN_CAPABILITY_PRIVACY;
	n->has_wpa = e.wpa.d;
	n->has_rsn = e.rsn.d && rsn_parse(e.rsn.d, e.rsn.n, &n->rsn);
	n->wmm = e.wmm.d;
	n->ht = e.ht_cap.d;
	n->vht = e.vht_cap.d;
	n->he = e.he_cap.d;
	n->ies = x->ies->data;
	n->ies_len = x->ies->len;
	n->age_ms = (osal_ns() - x->seen) / 1000000;
	n->failed = x->failed && osal_ns() - x->failed < 300000000000ull;
}

int wlan_networks(struct wlan *w, void (*f)(void *, const struct wlan_net *), void *arg)
{
	struct wbss *x;
	struct wlan_net n;
	int k = 0;
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l) {
		describe(x, &n);
		if (f)
			f(arg, &n);
		k++;
	}
	spin_unlock(&w->l);
	return k;
}

/* the faster bands, as long as they are strong enough; far behind: what the last scan did not hear
 * any more, and what failed within the last minute */
static int worth(const struct wlan *w, const struct wbss *x)
{
	int s = x->b.signal / 100, r = s + (x->band != NL80211_BAND_2GHZ && s > -72 ? 20 : 0) +
				       (x->band == NL80211_BAND_6GHZ && s > -72 ? 5 : 0);
	if (x->seen < w->scan_heard)
		r -= 60;
	if (x->failed && osal_ns() - x->failed < 60000000000ull)
		r -= 40;
	return r;
}

void scan_failed(struct wlan *w, const u8 *bssid)
{
	struct wbss *x;
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l)
		if (ether_addr_equal(x->b.bssid, bssid))
			x->failed = osal_ns();
	spin_unlock(&w->l);
}

u16 scan_heard_on(struct wlan *w, const u8 *bssid, u64 since)
{
	struct wbss *x;
	u16 f = 0;
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l)
		if (ether_addr_equal(x->b.bssid, bssid) && x->seen >= since)
			f = x->freq;
	spin_unlock(&w->l);
	return f;
}

struct wbss *scan_find(struct wlan *w, const struct wlan_join *j)
{
	struct wbss *x, *best = NULL, *r = NULL;
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l)
		if (x->ssid_len == j->ssid_len && !memcmp(x->ssid, j->ssid, j->ssid_len) &&
		    (j->has_bssid ? ether_addr_equal(x->b.bssid, j->bssid)
				  : !(x->b.channel->flags & IEEE80211_CHAN_DISABLED)) &&
		    (!best || worth(w, x) > worth(w, best)))
			best = x;
	if (best) {
		r = kmemdup(best, sizeof(*r), GFP_KERNEL);
		if (r) {
			r->ies = kmemdup(best->ies, sizeof(*r->ies) + best->ies->len, GFP_KERNEL);
			INIT_LIST_HEAD(&r->l);
			r->b.ies = r->b.beacon_ies = r->b.proberesp_ies = r->ies;
			if (!r->ies) {
				kfree(r);
				r = NULL;
			}
		}
	}
	spin_unlock(&w->l);
	return r;
}

/* ---- the scan itself: the card's firmware does it, channel by channel ---- */
struct sk_buff *ieee80211_probereq_get(struct ieee80211_hw *hw, const u8 *src, const u8 *ssid,
				       size_t n, size_t tail)
{
	struct sk_buff *s;
	struct ieee80211_hdr_3addr *h;
	u8 *p;
	if (n > 32)
		return NULL;
	s = alloc_skb(hw->extra_tx_headroom + sizeof(*h) + 2 + n + tail, GFP_KERNEL);
	if (!s)
		return NULL;
	skb_reserve(s, hw->extra_tx_headroom);
	h = skb_put(s, sizeof(*h));
	memset(h, 0, sizeof(*h));
	h->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_PROBE_REQ);
	eth_broadcast_addr(h->addr1);
	eth_broadcast_addr(h->addr3);
	ether_addr_copy(h->addr2, src);
	p = skb_put(s, 2 + n);
	p[0] = WLAN_EID_SSID;
	p[1] = n;
	memcpy(p + 2, ssid, n);
	return s;
}

/* This chip gets the 6 GHz channels in a scan of their own (WIPHY_FLAG_SPLIT_SCAN_6GHZ: Linux never
 * gives it both together); first is the one with the other bands */
static bool picked(const struct wlan *w, u16 freq)
{
	for (int i = 0; i < w->nonly; i++)
		if (w->only[i] == freq)
			return true;
	return !w->nonly;
}

static int pass(struct wlan *w, bool six)
{
	struct wiphy *wiphy = w->hw.wiphy;
	struct ieee80211_scan_request *r;
	struct wsix *told;
	int n = 0, k = 0, ret, nt = 0;
	size_t most = 0;
	u8 *p;
	for (int b = 0; b < NUM_NL80211_BANDS; b++)
		if (wiphy->bands[b])
			n += wiphy->bands[b]->n_channels;
	r = osal_alloc(sizeof(*r) + n * sizeof(r->req.channels[0]) +
		       (six ? WSIX_MAX * sizeof(struct cfg80211_scan_6ghz_params) : 0));
	p = osal_alloc(NUM_NL80211_BANDS * CAPS_MAX + (six ? WSIX_MAX * sizeof(*told) : 0));
	if (!r || !p) {
		kfree(r);
		kfree(p);
		return -ENOMEM;
	}
	r->req.n_ssids = w->scan_listen || w->scan_quiet ? 0 : 1 + w->nnames;
	told = (void *)(p + NUM_NL80211_BANDS * CAPS_MAX);
	if (six) {
		nt = rnr_collect(w, w->scan_ssid, r->req.n_ssids, told, WSIX_MAX);
		r->req.scan_6ghz_params = (void *)&r->req.channels[n];
	}
	for (int b = 0; b < NUM_NL80211_BANDS; b++) {
		struct ieee80211_supported_band *s = wiphy->bands[b];
		u8 *q = p + b * CAPS_MAX, *o = q;
		if (!s)
			continue;
		q += caps_rates(s, q);
		q += caps_ht(s, q);
		q += caps_vht(s, q);
		if (!wlan_no_he)
			q += caps_he(s, q, 160);
		r->ies.ies[b] = o;
		r->ies.len[b] = q - o;
		most = max_t(size_t, most, q - o);
		if ((b == NL80211_BAND_6GHZ) != six || (w->scan_listen && b != NL80211_BAND_2GHZ))
			continue;
		for (int i = 0; i < s->n_channels; i++) {
			struct ieee80211_channel *c = &s->channels[i];
			if (c->flags & IEEE80211_CHAN_DISABLED || !picked(w, c->center_freq))
				continue;
			bool here = false;
			for (int t = 0; t < nt; t++)
				if (told[t].freq == c->center_freq) {
					struct cfg80211_scan_6ghz_params *x =
						&r->req.scan_6ghz_params[r->req.n_6ghz_params];
					here = true;
					if (!r->req.n_ssids)
						continue; /* only listening */
					ether_addr_copy(x->bssid, told[t].bssid);
					x->channel_idx = k;
					x->short_ssid = told[t].name;
					x->short_ssid_valid = told[t].has_name;
					x->unsolicited_probe = told[t].active;
					x->psd_20 = IEEE80211_RNR_TBTT_PARAMS_PSD_RESERVED;
					r->req.n_6ghz_params++;
				}
			if (b == NL80211_BAND_6GHZ && !cfg80211_channel_is_psc(c) && !here &&
			    !w->nonly)
				continue;
			r->req.channels[k++] = c;
		}
	}
	if (!k) {
		kfree(r);
		kfree(p);
		return -ENODEV;
	}
	if (w->scan_listen)
		r->req.duration = 110;
	if (six)
		r->req.flags |= NL80211_SCAN_FLAG_COLOCATED_6GHZ;
	r->req.scan_6ghz = six;
	r->req.first_part = !six;
	r->req.ssids = w->scan_ssid;
	r->req.n_channels = k;
	r->req.ie_len = most;
	r->req.wiphy = wiphy;
	r->req.scan_start = jiffies;
	eth_broadcast_addr(r->req.bssid);
	ether_addr_copy(r->req.mac_addr, w->mac);
	w->scan = r;
	w->scan_buf = p;
	w->scanning = true;
	w->scan_aborted = false;
	ret = w->ops->hw_scan(&w->hw, w->vif, r);
	if (ret) {
		w->scanning = false;
		wiphy_work_cancel(wiphy, &w->scan_done);
		w->scan = NULL;
		w->scan_buf = NULL;
		kfree(r);
		kfree(p);
		return ret < 0 ? ret : -EOPNOTSUPP;
	}
	wiphy_delayed_work_queue(wiphy, &w->scan_late, msecs_to_jiffies(20000));
	return 0;
}

int scan_names(struct wlan *w, const struct rtw_name *names, int nn, int what, const u16 *freqs,
	       int nf)
{
	struct wbss *x, *t;
	int r;
	if (!w->active)
		return -ENETDOWN;
	if (w->broken)
		return -EIO;
	if (w->scanning)
		return -EBUSY;
	if (w->state >= WLAN_AUTH && w->state < WLAN_RUN)
		return -EBUSY;
	if (nn < 0 || nn > RTW_NAMES)
		return -EINVAL;
	for (int i = 0; i < nn; i++)
		if (!names[i].len || names[i].len > 32)
			return -EINVAL;
	w->scan_ssid[0].ssid_len = 0;
	w->nnames = nn;
	for (int i = 0; i < nn; i++) {
		w->scan_ssid[1 + i].ssid_len = names[i].len;
		memcpy(w->scan_ssid[1 + i].ssid, names[i].ssid, names[i].len);
	}
	spin_lock(&w->l);
	list_for_each_entry_safe (x, t, &w->bss, l)
		if (osal_ns() - x->seen > 60000000000ull)
			drop(w, x);
	spin_unlock(&w->l);
	w->scan_began = osal_ns();
	w->scan_listen = what & WSCAN_LISTEN24;
	w->scan_six = what & WSCAN_6GHZ && !w->scan_listen;
	w->scan_quiet = what & WSCAN_QUIET;
	w->nonly = min_t(int, nf, ARRAY_SIZE(w->only));
	if (w->nonly)
		memcpy(w->only, freqs, w->nonly * sizeof(freqs[0]));
	r = pass(w, false);
	if (r == -ENODEV && w->scan_six) {
		w->scan_six = false;
		r = pass(w, true);
	}
	if (r)
		w->scan_six = false;
	return r;
}

int scan_go(struct wlan *w, const u8 *ssid, u8 n, int what, const u16 *freqs, int nf)
{
	struct rtw_name a = {.len = n};
	if (n > 32)
		return -EINVAL;
	if (n)
		memcpy(a.ssid, ssid, n);
	return scan_names(w, &a, !!n, what, freqs, nf);
}

int wlan_scan_names(struct wlan *w, const struct rtw_name *names, int nn, int what,
		    const u16 *freqs, int nf)
{
	wiphy_lock(w->hw.wiphy);
	int r = scan_names(w, names, nn, what, freqs, nf);
	wiphy_unlock(w->hw.wiphy);
	return r;
}

int scan_start(struct wlan *w, const u8 *ssid, u8 n, int what)
{
	return scan_go(w, ssid, n, what, NULL, 0);
}

int wlan_scan_on(struct wlan *w, const u8 *ssid, u8 n, int what, const u16 *freqs, int nf)
{
	wiphy_lock(w->hw.wiphy);
	int r = scan_go(w, ssid, n, what, freqs, nf);
	wiphy_unlock(w->hw.wiphy);
	return r;
}

void ieee80211_scan_completed(struct ieee80211_hw *hw, struct cfg80211_scan_info *i)
{
	struct wlan *w = hw_to_wlan(hw);
	w->scan_aborted = i->aborted;
	wiphy_work_queue(hw->wiphy, &w->scan_done);
}

void scan_end(struct wlan *w) /* with the wiphy lock: now, whatever the card says */
{
	if (!w->scanning)
		return;
	w->scan_six = false;
	wiphy_work_cancel(w->hw.wiphy, &w->scan_done);
	w->ops->cancel_hw_scan(&w->hw, w->vif);
	wiphy_work_cancel(w->hw.wiphy, &w->scan_done);
	wiphy_delayed_work_cancel(w->hw.wiphy, &w->scan_late);
	w->scanning = false;
	kfree(w->scan);
	kfree(w->scan_buf);
	w->scan = NULL;
	w->scan_buf = NULL;
	if (w->ev.scan)
		w->ev.scan(w->ev.arg, true);
}

static void done(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, scan_done);
	if (!w->scanning)
		return;
	wiphy_delayed_work_cancel(wiphy, &w->scan_late);
	w->scanning = false;
	kfree(w->scan);
	kfree(w->scan_buf);
	w->scan = NULL;
	w->scan_buf = NULL;
	if (w->scan_six) {
		w->scan_six = false;
		if (!w->scan_aborted && !pass(w, true))
			return;
	}
	if (!w->scan_aborted && !w->scan_listen && !w->nonly)
		w->scan_heard = w->scan_began;
	if (w->ev.scan)
		w->ev.scan(w->ev.arg, w->scan_aborted);
}

static void late(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, scan_late.work);
	printk_("", "the card did not finish its scan");
	scan_end(w);
}

void scan_init(struct wlan *w)
{
	INIT_LIST_HEAD(&w->bss);
	wiphy_work_init(&w->scan_done, done);
	wiphy_delayed_work_init(&w->scan_late, late);
}

int wlan_scan(struct wlan *w, const u8 *ssid, u8 n, int what)
{
	wiphy_lock(w->hw.wiphy);
	int r = scan_start(w, ssid, n, what);
	wiphy_unlock(w->hw.wiphy);
	return r;
}

void wlan_scan_stop(struct wlan *w)
{
	wiphy_lock(w->hw.wiphy);
	scan_end(w);
	wiphy_unlock(w->hw.wiphy);
}
