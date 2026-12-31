// SPDX-License-Identifier: GPL-2.0-only
/* The connection: up and down, authentication, association, keys, and noticing that the access
 * point is gone. All of it runs with the wiphy lock. The order of the calls into the driver is
 * Linux's (net/mac80211/mlme.c). */
#include "wlan.h"
#include "crypto.h"
#define TRY_MS 300
#define TRIES 3

static void state(struct wlan *w, enum wlan_state s, enum wlan_why why, u16 code)
{
	WRITE_ONCE(w->state, s);
	if (w->ev.state)
		w->ev.state(w->ev.arg, s, why, code);
}

struct ieee80211_mgmt *sta_frame(struct wlan *w, struct sk_buff **s, u16 type, unsigned more)
{
	struct ieee80211_mgmt *m;
	*s = tx_new(w, 24 + more);
	if (!*s)
		return NULL;
	m = skb_put(*s, 24);
	memset(m, 0, 24);
	m->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT | type);
	ether_addr_copy(m->da, w->bssid);
	ether_addr_copy(m->sa, w->vif->addr);
	ether_addr_copy(m->bssid, w->bssid);
	return m;
}

/* ---- keys ---- */
static void key_free(struct wlan *w, struct wkey *k, bool pair)
{
	if (!k)
		return;
	if (k->in_hw)
		w->ops->set_key(&w->hw, DISABLE_KEY, w->vif, pair ? w->sta : NULL, k->c);
	crypto_wipe(k->c->key, 32);
	shim_kfree_rcu(k->c);
	shim_kfree_rcu(k);
}

enum { KEY_PAIR, KEY_GROUP, KEY_MGMT };

static int key_set(struct wlan *w, const struct supp_key *n, int kind)
{
	bool pair = kind == KEY_PAIR;
	struct wkey **at = pair               ? &w->ptk
			   : kind == KEY_MGMT ? &w->igtk[n->idx & 1]
					      : &w->gtk[n->idx & 3],
		    *k, *old = *at;
	int r;
	u64 rsc = 0;
	if (n->len != 16)
		return -EINVAL;
	if (old && !memcmp(old->c->key, n->tk, 16))
		return 0; /* the same key again: its counters must go on (KRACK) */
	k = kzalloc_obj(*k);
	if (!k)
		return -ENOMEM;
	k->c = osal_alloc(sizeof(*k->c) + 32);
	if (!k->c) {
		kfree(k);
		return -ENOMEM;
	}
	k->c->cipher = kind == KEY_MGMT ? WLAN_CIPHER_SUITE_AES_CMAC : WLAN_CIPHER_SUITE_CCMP;
	k->c->icv_len = kind == KEY_MGMT ? sizeof(struct ieee80211_mmie) : 8;
	k->c->iv_len = kind == KEY_MGMT ? 0 : 8;
	k->c->keyidx = pair ? 0 : n->idx & 7;
	k->c->keylen = 16;
	k->c->link_id = -1;
	k->c->flags = pair ? IEEE80211_KEY_FLAG_PAIRWISE : 0;
	memcpy(k->c->key, n->tk, 16);
	for (int i = 5; i >= 0; i--)
		rsc = rsc << 8 | n->rsc[i];
	if (!pair)
		for (int i = 0; i < ARRAY_SIZE(k->pn); i++)
			k->pn[i] = rsc;
	WRITE_ONCE(*at, NULL);
	key_free(w, old, pair);
	r = w->ops->set_key(&w->hw, SET_KEY, w->vif, pair ? w->sta : NULL, k->c);
	if (r && kind == KEY_MGMT) {
		printk_("",
			"the card does not take the management group key (%d); it is checked here "
			"anyway",
			r);
		mb();
		WRITE_ONCE(*at, k);
		return 0;
	}
	if (r) {
		crypto_wipe(k->c->key, 32);
		kfree(k->c);
		kfree(k);
		return r;
	}
	if (pair && old)
		osal_sleep_us(3000); /* what the card decrypted with the old key has gone through
					the receive thread, and was dropped there */
	k->in_hw = true;
	mb();
	WRITE_ONCE(*at, k);
	return 0;
}

static void
drain(struct wlan *w) /* what is waiting goes out before the keys change; not longer than 50 ms */
{
	for (int i = 0; i < 50; i++) {
		bool busy = false;
		for (int t = 0; t < IEEE80211_NUM_TIDS; t++)
			if ((!w->rekey || t == 7) && w->sta->txq[t] &&
			    READ_ONCE(txq_wtxq(w->sta->txq[t])->q.qlen))
				busy = true;
		if (!busy)
			break;
		osal_sleep_us(1000);
	}
	w->ops->flush(&w->hw, w->vif, BIT(w->hw.queues) - 1, false);
}

/* new pairwise keys while connected: the access point takes them from message 4 on. So the data
 * waits from before message 4 until the new key is in use; class 7 carries only key messages.
 * Without classes (no WMM) nothing can wait */
static void quiet(struct wlan *w, bool on)
{
	spin_lock(&w->l);
	w->rekey = on;
	spin_unlock(&w->l);
	if (on) {
		synchronize_net();
		w->ops->flush(&w->hw, w->vif, BIT(w->hw.queues) - 1, false);
	} else
		tx_wake(w);
}

/* ---- the pieces of a connection, taken apart in reverse ---- */
static void sta_free(struct wlan *w, struct ieee80211_sta *s)
{
	if (!s)
		return;
	for (int i = 0; i < ARRAY_SIZE(s->txq); i++)
		txq_free(w, s->txq[i]);
	shim_kfree_rcu(s);
}

void wmm_set(struct wlan *w, const struct wlan_elems *e)
{
	static const u8 ac_of[4] = {IEEE80211_AC_BE, IEEE80211_AC_BK, IEEE80211_AC_VI,
				    IEEE80211_AC_VO};

	static const struct {
		u8 aifs, min, max;
		u16 txop;
	} def[4] = {{3, 4, 10, 0},
		    {7, 4, 10, 0},
		    {2, 3, 4, 94},
		    {2, 2, 3, 47}}; /* best effort, background, video, voice */
	const struct ieee80211_mu_edca_param_set *mu =
		e && w->he && e->he_mu_edca.d ? (const void *)e->he_mu_edca.d : NULL;
	if (!e) {
		for (int i = 0; i < 4; i++) {
			struct ieee80211_tx_queue_params p = {
				.aifs = 2, .cw_min = 15, .cw_max = 1023};
			w->ops->conf_tx(&w->hw, w->vif, 0, i, &p);
		}
		return;
	} /* without WMM: all alike, as Linux sets them (ieee80211_set_wmm_default) */
	for (int i = 0; i < 4; i++) {
		struct ieee80211_tx_queue_params p = {};
		const u8 *a = e && e->wmm.d ? e->wmm.d + 8 + 4 * i : NULL;
		int k = a ? a[0] >> 5 & 3 : i;
		p.aifs = a ? max(a[0] & 15, 2) : def[k].aifs;
		p.cw_min = (1 << (a ? a[1] & 15 : def[k].min)) - 1;
		p.cw_max = (1 << (a ? a[1] >> 4 : def[k].max)) - 1;
		p.txop = a ? get_unaligned_le16(a + 2) : def[k].txop;
		p.acm = a && a[0] & 0x10;
		if (!p.cw_min || p.cw_min > p.cw_max) {
			p.aifs = def[k].aifs;
			p.cw_min = (1 << def[k].min) - 1;
			p.cw_max = (1 << def[k].max) - 1;
			p.txop = def[k].txop;
		}
		if (mu) {
			p.mu_edca = true;
			p.mu_edca_param_rec = k == 0   ? mu->ac_be
					      : k == 1 ? mu->ac_bk
					      : k == 2 ? mu->ac_vi
						       : mu->ac_vo;
		}
		w->ops->conf_tx(&w->hw, w->vif, 0, ac_of[k], &p);
	}
}

static void sta_down(struct wlan *w,
		     enum ieee80211_sta_state from) /* from the state the driver knows to nothing */
{
	struct ieee80211_vif *v = w->vif;
	struct ieee80211_sta *s = w->sta;
	struct ieee80211_bss_conf *b = &v->bss_conf;
	bool was = v->cfg.assoc;
	struct wkey *k = w->ptk;
	WRITE_ONCE(w->port, false);
	mfp_down(w);
	if (s)
		ba_down(w);
	if (from > IEEE80211_STA_ASSOC) {
		w->ops->sta_state(&w->hw, v, s, from, IEEE80211_STA_ASSOC);
		from = IEEE80211_STA_ASSOC;
	}
	WRITE_ONCE(w->ptk, NULL);
	key_free(w, k, true);
	for (int i = 0; i < 4; i++) {
		k = w->gtk[i];
		WRITE_ONCE(w->gtk[i], NULL);
		key_free(w, k, false);
	}
	for (int i = 0; i < 2; i++) {
		k = w->igtk[i];
		WRITE_ONCE(w->igtk[i], NULL);
		key_free(w, k, false);
	}
	eth_zero_addr(w->bssid);
	eth_zero_addr(w->beaconer);
	while (from > IEEE80211_STA_NOTEXIST) {
		w->ops->sta_state(&w->hw, v, s, from, from - 1);
		from--;
	}
	spin_lock(&w->l);
	WRITE_ONCE(w->sta, NULL);
	spin_unlock(&w->l);
	v->cfg.assoc = false;
	v->cfg.aid = 0;
	v->cfg.ssid_len = 0;
	eth_zero_addr(v->cfg.ap_addr);
	if (was)
		w->ops->vif_cfg_changed(&w->hw, v, BSS_CHANGED_ASSOC);
	b->bssid = w->bssid;
	b->nontransmitted = false;
	b->bssid_index = b->bssid_indicator = 0;
	b->qos = false;
	b->he_support = false;
	memset(&b->he_bss_color, 0, sizeof(b->he_bss_color));
	b->use_cts_prot = b->use_short_preamble = b->use_short_slot = false;
	b->power_type = IEEE80211_REG_UNSET_AP;
	w->ops->link_info_changed(&w->hw, v, b,
				  BSS_CHANGED_BSSID | BSS_CHANGED_QOS | BSS_CHANGED_HT |
					  BSS_CHANGED_HE_BSS_COLOR | BSS_CHANGED_ERP_CTS_PROT |
					  BSS_CHANGED_ERP_PREAMBLE | BSS_CHANGED_ERP_SLOT |
					  BSS_CHANGED_MU_GROUPS);
	wmm_set(w, NULL);
	b->dtim_period = 0;
	if (b->chanctx_conf) {
		struct ieee80211_chanctx_conf *c = w->ctx;
		w->ops->unassign_vif_chanctx(&w->hw, v, b, c);
		rcu_assign_pointer(b->chanctx_conf, NULL);
		w->ops->remove_chanctx(&w->hw, c);
		shim_kfree_rcu(c);
		w->ctx = NULL;
	}
	if (w->reg.initiator == NL80211_REGDOM_SET_BY_COUNTRY_IE) {
		memcpy(w->left_cc, w->reg.alpha2, 2);
		w->left_t = osal_ns();
	}
	reg_country(w, NULL);
	b->bss = NULL;
	memset(&b->chanreq, 0, sizeof(b->chanreq));
	sta_free(w, s);
	w->wme = w->secure = false;
	w->csa = false;
	WRITE_ONCE(w->hush, false);
	if (w->full) {
		w->full = false;
		if (w->ev.tx_room)
			w->ev.tx_room(w->ev.arg);
	} /* its queues are gone with it */
	if (w->ap) {
		kfree(w->ap->ies);
		kfree(w->ap);
		w->ap = NULL;
	}
	kfree(w->assoc);
	w->assoc = NULL;
	crypto_wipe(&w->supp, sizeof(w->supp));
	crypto_wipe(&w->so, sizeof(w->so));
	auth_down(w);
}

static void ps_now(struct wlan *w, bool on)
{
	if (!w->vif || w->vif->cfg.ps == on)
		return;
	w->vif->cfg.ps = on;
	w->ops->vif_cfg_changed(&w->hw, w->vif, BSS_CHANGED_PS);
}

void wlan_ps(struct wlan *w, bool on)
{
	wiphy_lock(w->hw.wiphy);
	w->ps = on;
	if (w->state == WLAN_RUN || !on)
		ps_now(w, on);
	wiphy_unlock(w->hw.wiphy);
}

static enum ieee80211_sta_state known(struct wlan *w)
{
	return w->state == WLAN_RUN     ? IEEE80211_STA_AUTHORIZED
	       : w->state == WLAN_KEYS  ? IEEE80211_STA_ASSOC
	       : w->state == WLAN_ASSOC ? IEEE80211_STA_AUTH
					: IEEE80211_STA_NONE;
}

void sta_stop(struct wlan *w, enum wlan_why why, u16 code, bool say)
{
	struct sk_buff *s;
	struct ieee80211_mgmt *m;
	if (w->state <= WLAN_IDLE)
		return;
	WRITE_ONCE(w->port, false);
	wiphy_delayed_work_cancel(w->hw.wiphy, &w->timer);
	wiphy_delayed_work_cancel(w->hw.wiphy, &w->watch);
	wiphy_delayed_work_cancel(w->hw.wiphy, &w->csa_wk);
	wiphy_work_cancel(w->hw.wiphy, &w->leave_wk);
	if (w->scanning)
		scan_end(w);
	enum ieee80211_sta_state from = known(w);
	if (why == WHY_KEYS)
		auth_bad_key(w);
	if (why == WHY_NO_ANSWER || why == WHY_LOST || why == WHY_AUTH_REFUSED ||
	    why == WHY_ASSOC_REFUSED)
		scan_failed(w, w->bssid);
	if (say && !w->broken && w->state >= WLAN_ASSOC) {
		m = sta_frame(w, &s, IEEE80211_STYPE_DEAUTH, 2);
		if (m) {
			put_unaligned_le16(WLAN_REASON_DEAUTH_LEAVING, skb_put(s, 2));
			tx_mgmt(w, s);
			w->ops->flush(&w->hw, w->vif, BIT(w->hw.queues) - 1, false);
		}
	}
	sta_down(w, from);
	skb_queue_purge(&w->rxq);
	state(w, WLAN_IDLE, why, code);
}

void sta_lost(struct wlan *w, enum wlan_why why)
{
	w->leave_why = why;
	wiphy_work_queue(w->hw.wiphy, &w->leave_wk);
} /* from any thread */

static void leave_work(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, leave_wk);
	if (w->broken && w->scanning)
		scan_end(w);
	if (w->state > WLAN_IDLE)
		sta_stop(w, w->leave_why, 0, !w->broken);
	else if (w->broken && w->active)
		state(w, WLAN_IDLE, WHY_CARD, 0);
}

/* The firmware or the card reported an error that only a new start cures; the driver has switched
 * the card off already. Linux starts it again and puts everything back. Here so far: the connection
 * and a scan end, nothing goes to the card any more, and the side above starts anew (wlan_down,
 * wlan_up). */
void ieee80211_restart_hw(struct ieee80211_hw *h)
{
	struct wlan *w = hw_to_wlan(h);
	printk_("", "the card had an error and was stopped");
	WRITE_ONCE(w->broken, true);
	sta_lost(w, WHY_CARD);
}

/* ---- frames ---- */
static int make_assoc(struct wlan *w, const struct wlan_elems *e) /* everything behind the header */
{
	struct ieee80211_supported_band *sb = w->hw.wiphy->bands[w->ap->band];
	u8 *p = osal_alloc(1024), *o = p;
	u16 cap = WLAN_CAPABILITY_ESS;
	bool spec = w->ap->b.capability & WLAN_CAPABILITY_SPECTRUM_MGMT &&
		    sb->band != NL80211_BAND_2GHZ;
	if (!p)
		return -ENOMEM;
	if (w->ap->b.capability & WLAN_CAPABILITY_PRIVACY)
		cap |= WLAN_CAPABILITY_PRIVACY;
	if (sb->band == NL80211_BAND_2GHZ)
		cap |= WLAN_CAPABILITY_SHORT_SLOT_TIME | WLAN_CAPABILITY_SHORT_PREAMBLE;
	if (spec)
		cap |= WLAN_CAPABILITY_SPECTRUM_MGMT;
	put_unaligned_le16(cap, p);
	put_unaligned_le16(w->hw.max_listen_interval ?: 5, p + 2);
	p += 4;
	if (w->jn.re) {
		memcpy(p, w->jn.from, 6);
		p += 6;
	}
	*p++ = WLAN_EID_SSID;
	*p++ = w->jn.ssid_len;
	memcpy(p, w->jn.ssid, w->jn.ssid_len);
	p += w->jn.ssid_len;
	p += caps_rates(sb, p);
	if (spec) {
		struct ieee80211_channel *c = w->ap->b.channel;
		*p++ = WLAN_EID_PWR_CAPABILITY;
		*p++ = 2;
		*p++ = 0;
		*p++ = c->max_power;
		*p++ = WLAN_EID_SUPPORTED_CHANNELS;
		u8 *l = p++;
		for (int i = 0; i < sb->n_channels && p - l < 100; i++)
			if (!(sb->channels[i].flags & IEEE80211_CHAN_DISABLED)) {
				*p++ = ieee80211_frequency_to_channel(sb->channels[i].center_freq);
				*p++ = 1;
			}
		*l = p - l - 1;
	}
	if (w->secure) {
		memcpy(p, w->supp.own_rsn, w->supp.own_len);
		p += w->supp.own_len;
		memcpy(p, w->supp.own_rsnx, w->supp.own_rsnx_len);
		p += w->supp.own_rsnx_len;
	}
	if (w->vif->bss_conf.chanreq.oper.width != NL80211_CHAN_WIDTH_20_NOHT) {
		if (e->ht_cap.d)
			p += caps_ht(sb, p);
		if (e->vht_cap.d || w->he)
			p += caps_ext(sb, p, w->he);
		if (e->vht_cap.d)
			p += caps_vht(sb, p);
		if (w->he)
			p += caps_he(sb, p, ({
					     int x = w->vif->bss_conf.chanreq.oper.width;
					     x == NL80211_CHAN_WIDTH_160  ? 160
					     : x == NL80211_CHAN_WIDTH_80 ? 80
					     : x == NL80211_CHAN_WIDTH_40 ? 40
									  : 20;
				     }));
	}
	if (w->wme) {
		memcpy(p, "\xdd\x07\x00\x50\xf2\x02\x00\x01\x00", 9);
		p += 9;
	}
	w->assoc = o;
	w->assoc_len = p - o;
	return 0;
}

static void send_assoc(struct wlan *w)
{
	struct sk_buff *s;
	struct ieee80211_mgmt *m =
		sta_frame(w, &s, w->jn.re ? IEEE80211_STYPE_REASSOC_REQ : IEEE80211_STYPE_ASSOC_REQ,
			  w->assoc_len);
	if (m) {
		skb_put_data(s, w->assoc, w->assoc_len);
		tx_mgmt(w, s);
	}
}

static void timer(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, timer.work);
	if (w->state == WLAN_KEYS) {
		sta_stop(w, WHY_KEYS, 0, true);
		return;
	}
	if (w->state != WLAN_AUTH && w->state != WLAN_ASSOC)
		return;
	if (w->comeback) {
		w->comeback = 0;
		w->tries = 0;
		send_assoc(w);
		wiphy_delayed_work_queue(wiphy, &w->timer, msecs_to_jiffies(TRY_MS));
		return;
	}
	if (++w->tries >= TRIES) {
		sta_stop(w,
			 w->state == WLAN_AUTH && w->auth == AUTH_CONFIRM ? WHY_KEYS
									  : WHY_NO_ANSWER,
			 0, false);
		return;
	} /* it answered the commit, but nothing after our confirm: that is how some say that the
	     password is wrong */
	if (w->state == WLAN_AUTH) {
		auth_send(w);
		wiphy_delayed_work_queue(wiphy, &w->timer, msecs_to_jiffies(auth_ms(w)));
	} else {
		send_assoc(w);
		wiphy_delayed_work_queue(wiphy, &w->timer, msecs_to_jiffies(TRY_MS));
	}
}

/* the access point is asked with an empty frame when nothing was heard from it for a while; the
 * card reports whether it was acknowledged */
static void watch(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, watch.work);
	u64 quiet;
	if (w->state < WLAN_KEYS)
		return;
	quiet = osal_ns() - w->last_rx;
	if (w->ps && w->state == WLAN_RUN && osal_ns() - w->ps_off > 2000000000ull)
		ps_now(w, true);
	if (w->scanning || quiet < 3000000000ull) {
		w->probes = 0;
		wiphy_delayed_work_queue(wiphy, &w->watch, msecs_to_jiffies(1000));
		return;
	}
	if (w->probes >= 4) {
		sta_stop(w, WHY_LOST, 0, false);
		return;
	}
	struct sk_buff *s = ieee80211_nullfunc_get(&w->hw, w->vif, -1, false);
	w->probes++;
	if (s) {
		s->mark = TXM_PROBE;
		tx_mgmt(w, s);
	}
	wiphy_delayed_work_queue(wiphy, &w->watch, msecs_to_jiffies(300));
}

void ieee80211_beacon_loss(struct ieee80211_vif *v)
{
	struct wlan *w = wlan_the;
	if (w && w->state >= WLAN_KEYS) {
		w->last_rx = 0;
		wiphy_delayed_work_queue(w->hw.wiphy, &w->watch, 0);
	}
}

void ieee80211_connection_loss(struct ieee80211_vif *v)
{
	struct wlan *w = wlan_the;
	if (w)
		sta_lost(w, WHY_LOST);
}

/* The access point announces another channel (in its beacons or in a frame of its own): in COUNT
 * beacons it will be there. We go along by joining it there anew, which takes some tenths of a
 * second (keep.c); the announcement is repeated, so the last one heard counts. From the receive
 * thread: only notes and a timer */
static void csa_go(struct wlan *w, struct ieee80211_channel *now, int band, u8 ch, u8 mode,
		   u8 count)
{
	struct ieee80211_channel *c =
		ieee80211_get_channel(w->hw.wiphy, ieee80211_channel_to_frequency(ch, band));
	unsigned ms = count * max_t(u16, w->vif->bss_conf.beacon_int, 10) * 1024 / 1000 + 30;
	if (w->state != WLAN_RUN || count > 200)
		return;
	if (c && c == now)
		return; /* still named in the first beacons there */
	if (!w->csa)
		printk_("", "the access point goes to another channel in %u beacons", count);
	w->csa = true;
	w->csa_freq = c && !(c->flags & IEEE80211_CHAN_DISABLED) ? c->center_freq : 0;
	if (mode)
		WRITE_ONCE(w->hush, true);
	wiphy_delayed_work_queue(w->hw.wiphy, &w->csa_wk, msecs_to_jiffies(ms));
}

static int op_band(u8 op, int band)
{
	return op >= 81 && op <= 84     ? NL80211_BAND_2GHZ
	       : op >= 115 && op <= 130 ? NL80211_BAND_5GHZ
	       : op >= 131 && op <= 136 ? NL80211_BAND_6GHZ
					: band;
} /* the standard's global classes */

void sta_csa(struct wlan *w, struct ieee80211_channel *now, const u8 *ie, size_t n)
{
	struct wlan_elems e;
	if (w->state != WLAN_RUN || !w->vif)
		return;
	wlan_elems(ie, n, &e);
	if (e.ecsa.d)
		csa_go(w, now, op_band(e.ecsa.d[1], now->band), e.ecsa.d[2], e.ecsa.d[0],
		       e.ecsa.d[3]);
	else if (e.csa.d)
		csa_go(w, now, now->band, e.csa.d[1], e.csa.d[0], e.csa.d[2]);
}

static void csa_action(struct wlan *w, const u8 *p,
		       unsigned n) /* spectrum management, channel switch: elements. Public,
				      extended channel switch: mode, class, channel, count */
{
	struct ieee80211_channel *now = w->vif->bss_conf.chanreq.oper.chan;
	if (!now)
		return;
	if (n >= 2 && p[0] == WLAN_CATEGORY_SPECTRUM_MGMT && p[1] == WLAN_ACTION_SPCT_CHL_SWITCH)
		sta_csa(w, now, p + 2, n - 2);
	else if (n >= 6 && p[0] == WLAN_CATEGORY_PUBLIC && p[1] == WLAN_PUB_ACTION_EXT_CHANSW_ANN)
		csa_go(w, now, op_band(p[3], now->band), p[4], p[2], p[5]);
}

static void csa_work(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, csa_wk.work);
	if (w->csa && w->state == WLAN_RUN)
		sta_stop(w, w->csa_freq ? WHY_MOVED : WHY_LOST, 0, false);
}

static void run(struct wlan *w)
{
	wiphy_delayed_work_cancel(w->hw.wiphy, &w->timer);
	w->ops->sta_state(&w->hw, w->vif, w->sta, IEEE80211_STA_ASSOC, IEEE80211_STA_AUTHORIZED);
	if (w->ps)
		ps_now(w, true);
	{
		int x = w->vif->bss_conf.chanreq.oper.width;
		printk_("", "connected: %s%s%s, %s, %u MHz wide at %u",
			!w->secure                      ? "open"
			: w->supp.akm == AKM_SAE        ? w->pmksa_used ? "WPA3 with a kept key"
							  : w->h2e      ? "WPA3 (hash to element)"
									: "WPA3 (hunting and pecking)"
			: w->supp.akm == AKM_PSK_SHA256 ? "WPA2 with SHA-256"
							: "WPA2",
			w->mfp ? ", protected management frames" : "",
			w->vif->bss_conf.nontransmitted ? ", in another's beacon" : "",
			w->he                                   ? "ax"
			: w->sta->deflink.vht_cap.vht_supported ? "ac"
			: w->sta->deflink.ht_cap.ht_supported   ? "n"
								: "a/b/g",
			x == NL80211_CHAN_WIDTH_160  ? 160
			: x == NL80211_CHAN_WIDTH_80 ? 80
			: x == NL80211_CHAN_WIDTH_40 ? 40
						     : 20,
			w->ap->freq);
	}
	state(w, WLAN_RUN, WHY_NONE, 0);
	WRITE_ONCE(w->port, true);
}

static void associated(struct wlan *w, const u8 *ie, size_t n, u16 aid)
{
	struct ieee80211_vif *v = w->vif;
	struct ieee80211_bss_conf *b = &v->bss_conf;
	struct ieee80211_supported_band *sb = w->hw.wiphy->bands[w->ap->band];
	struct wlan_elems r, a;
	u32 basic;
	struct ieee80211_link_sta *ls = &w->sta->deflink;
	wlan_elems(ie, n, &r);
	wlan_elems(w->ap->ies->data, w->ap->ies->len, &a);
	if (r.rates.d)
		ls->supp_rates[sb->band] = caps_peer_rates(&r, sb, &basic);
	caps_peer(w, &r, sb, &b->chanreq.oper, ls);
	w->sta->aid = aid;
	w->sta->wme = w->wme = w->wme && r.wmm.d;
	w->sta->max_amsdu_subframes = 0;
	b->qos = w->wme;
	b->assoc_capability = w->ap->b.capability;
	b->ht_operation_mode =
		a.ht_op.d ? le16_to_cpu(((const struct ieee80211_ht_operation *)a.ht_op.d)
						->operation_mode)
			  : 0;
	b->dtim_period = a.tim.d && a.tim.d[1] ? a.tim.d[1] : 1;
	if (b->nontransmitted) {
		const struct element *ix = cfg80211_find_elem(WLAN_EID_MULTI_BSSID_IDX,
							      w->ap->ies->data, w->ap->ies->len);
		if (ix && ix->datalen >= 2 && ix->data[1])
			b->dtim_period = ix->data[1];
	}
	w->sta->mfp = w->secure && w->supp.mfp;
	WRITE_ONCE(w->mfp, w->sta->mfp);
	b->he_support = ls->he_cap.has_he;
	if (w->ap->band == NL80211_BAND_6GHZ && !b->he_support) {
		sta_stop(w, WHY_ASSOC_REFUSED, 0, true);
		return;
	} /* nothing else is allowed there */
	const struct wel *op = r.he_op.d ? &r.he_op : &a.he_op;
	memset(&b->he_oper, 0, sizeof(b->he_oper));
	if (b->he_support && op->d) {
		const struct ieee80211_he_operation *o = (const void *)op->d;
		u32 p = le32_to_cpu(o->he_oper_params);
		b->he_oper.params = p;
		b->he_oper.nss_set = le16_to_cpu(o->he_mcs_nss_set);
		b->he_bss_color.partial = u32_get_bits(p, IEEE80211_HE_OPERATION_PARTIAL_BSS_COLOR);
		b->htc_trig_based_pkt_ext = p & IEEE80211_HE_OPERATION_DFLT_PE_DURATION_MASK;
		b->frame_time_rts_th = u32_get_bits(p, IEEE80211_HE_OPERATION_RTS_THRESHOLD_MASK);
		b->he_bss_color.color = u32_get_bits(p, IEEE80211_HE_OPERATION_BSS_COLOR_MASK);
		b->he_bss_color.enabled = !(p & IEEE80211_HE_OPERATION_BSS_COLOR_DISABLED);
	}
	wmm_set(w, w->wme ? (r.wmm.d ? &r : &a) : NULL);
	w->ops->sta_state(&w->hw, v, w->sta, IEEE80211_STA_AUTH, IEEE80211_STA_ASSOC);
	w->aid = v->cfg.aid = aid;
	v->cfg.assoc = true;
	w->ops->vif_cfg_changed(&w->hw, v, BSS_CHANGED_ASSOC);
	w->ops->link_info_changed(
		&w->hw, v, b,
		BSS_CHANGED_ERP_CTS_PROT | BSS_CHANGED_ERP_PREAMBLE | BSS_CHANGED_ERP_SLOT |
			BSS_CHANGED_HT | BSS_CHANGED_BASIC_RATES | BSS_CHANGED_BEACON_INT |
			BSS_CHANGED_BSSID | BSS_CHANGED_QOS | BSS_CHANGED_BEACON_INFO |
			BSS_CHANGED_BANDWIDTH | (b->he_support ? BSS_CHANGED_HE_BSS_COLOR : 0));
	if (a.country.d && !(a.country.n & 1))
		reg_country(w, a.country.d);
	w->last_rx = osal_ns();
	w->beacons = 0;
	w->probes = 0;
	wiphy_delayed_work_queue(w->hw.wiphy, &w->watch, msecs_to_jiffies(1000));
	state(w, WLAN_KEYS, WHY_NONE, 0);
	if (!w->secure) {
		run(w);
		return;
	}
	wiphy_delayed_work_queue(w->hw.wiphy, &w->timer, msecs_to_jiffies(10000));
}

/* What an access point changes in its beacons while we are there (mlme.c,
 * ieee80211_rx_mgmt_beacon): how its classes take turns (WMM, and for Wi-Fi 6 the times in which it
 * asks the stations itself), and its colour. From the receive thread: a fingerprint, and a copy for
 * the worker when it is a new one. The first beacon sets it */
static u32 bcn_print(const struct wlan_elems *e)
{
	u32 h = 1;
	if (e->wmm.d)
		h = (e->wmm.d[6] & 15) << 8 | 1;
	if (e->he_mu_edca.d)
		h |= (e->he_mu_edca.d[0] & 15) << 12 | 2;
	if (e->he_op.d)
		h |= (get_unaligned_le32(e->he_op.d) >> 24 & 0xff) << 16 | 4;
	return h;
}

void sta_beacon(struct wlan *w, const u8 *ie,
		size_t n) /* for a network in another's beacon: what it takes over from there. Its
			     own differences in these points are not followed */
{
	struct wlan_elems e;
	u32 h;
	struct cfg80211_bss_ies *c, *old;
	if (READ_ONCE(w->state) != WLAN_RUN || n > 2000)
		return;
	wlan_elems(ie, n, &e);
	h = bcn_print(&e);
	if (h == w->bcn)
		return;
	if (!w->bcn) {
		w->bcn = h;
		return;
	}
	c = osal_alloc(sizeof(*c) + n);
	if (!c)
		return;
	w->bcn = h;
	c->len = n;
	memcpy(c->data, ie, n);
	spin_lock(&w->l);
	old = w->bcn_ies;
	w->bcn_ies = c;
	spin_unlock(&w->l);
	kfree(old);
	wiphy_work_queue(w->hw.wiphy, &w->bcn_wk);
}

static void bcn_work(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, bcn_wk);
	struct cfg80211_bss_ies *c;
	struct wlan_elems e;
	spin_lock(&w->l);
	c = w->bcn_ies;
	w->bcn_ies = NULL;
	spin_unlock(&w->l);
	if (!c)
		return;
	if (w->state != WLAN_RUN) {
		kfree(c);
		return;
	}
	struct ieee80211_bss_conf *b = &w->vif->bss_conf;
	wlan_elems(c->data, c->len, &e);
	w->bcn_changes++;
	if (w->wme && e.wmm.d)
		wmm_set(w, &e);
	if (b->he_support && e.he_op.d) {
		u32 p = get_unaligned_le32(e.he_op.d);
		u8 col = u32_get_bits(p, IEEE80211_HE_OPERATION_BSS_COLOR_MASK);
		bool on = !(p & IEEE80211_HE_OPERATION_BSS_COLOR_DISABLED);
		if (col != b->he_bss_color.color || on != b->he_bss_color.enabled) {
			b->he_bss_color.color = col;
			b->he_bss_color.enabled = on;
			b->he_bss_color.partial =
				u32_get_bits(p, IEEE80211_HE_OPERATION_PARTIAL_BSS_COLOR);
			w->ops->link_info_changed(&w->hw, w->vif, b, BSS_CHANGED_HE_BSS_COLOR);
		}
	}
	kfree(c);
}

static void keyframe(struct wlan *w, struct sk_buff *s)
{
	struct supp_out *o = &w->so;
	const char *bad;
	struct sk_buff *r;
	if (!w->secure || w->state < WLAN_KEYS)
		return;
	bad = supp_rx(&w->supp, s->data, s->len, o);
	if (bad) {
		printk_("", "key frame ignored: %s", bad);
		return;
	}
	if (w->state == WLAN_RUN) {
		w->ps_off = osal_ns();
		ps_now(w, false);
	} /* awake while keys are renewed: the access point does not wait long for the answers.
	     watch() lets it sleep again */
	w->m1_seen = true;
	bool again = o->set_ptk && w->ptk && w->wme;
	if (again)
		quiet(w, true);
	if (o->reply_len && (r = tx_new(w, 60 + o->reply_len))) {
		skb_reserve(r, 40);
		u8 *p = skb_put(r, 14);
		ether_addr_copy(p, w->bssid);
		ether_addr_copy(p + 6, w->vif->addr);
		put_unaligned_be16(ETH_P_PAE, p + 12);
		skb_put_data(r, o->reply, o->reply_len);
		tx_ether(w, r, s->mark ? 0 : TXM_PLAIN);
	}
	if (o->set_ptk || o->set_gtk || o->set_igtk) {
		int e = 0;
		drain(w);
		if (o->set_ptk) {
			ieee80211_stop_queues(&w->hw);
			e = key_set(w, &o->ptk, KEY_PAIR);
			ieee80211_wake_queues(&w->hw);
		}
		if (!e && o->set_gtk)
			e = key_set(w, &o->gtk, KEY_GROUP);
		if (!e && o->set_igtk)
			e = key_set(w, &o->igtk, KEY_MGMT);
		if (again)
			quiet(w, false);
		if (e) {
			crypto_wipe(o, sizeof(*o));
			sta_stop(w, WHY_CARD, -e, true);
			return;
		}
	}
	if (w->state == WLAN_RUN) {
		if (o->set_ptk)
			w->renewed[0]++;
		if (o->set_gtk)
			w->renewed[1]++;
		if (o->set_ptk || o->set_gtk)
			printk_("", "keys renewed:%s%s (%d and %d times in this connection)",
				o->set_ptk ? " our own" : "", o->set_gtk ? " the group's" : "",
				w->renewed[0], w->renewed[1]);
	}
	bool done = o->done;
	u16 fail = o->fail;
	crypto_wipe(o, sizeof(*o));
	if (fail) {
		sta_stop(w, WHY_KEYS, fail, true);
		return;
	}
	if (done && w->state == WLAN_KEYS)
		run(w);
}

static int auth_anew(
	struct wlan *w) /* from the association back to the authentication, without the kept key */
{
	struct wlan_elems e;
	int r;
	auth_bad_key(w);
	wlan_elems(w->ap->ies->data, w->ap->ies->len, &e);
	w->ops->sta_state(&w->hw, w->vif, w->sta, IEEE80211_STA_AUTH, IEEE80211_STA_NONE);
	state(w, WLAN_AUTH, WHY_NONE, 0);
	kfree(w->assoc);
	w->assoc = NULL;
	w->tries = 0;
	r = auth_begin(w, w->h2e);
	if (!r)
		r = make_assoc(w, &e);
	if (!r)
		wiphy_delayed_work_queue(w->hw.wiphy, &w->timer, msecs_to_jiffies(auth_ms(w)));
	return r;
}

static void gotmgmt(struct wlan *w, struct sk_buff *s)
{
	const struct ieee80211_mgmt *m = (const void *)s->data;
	__le16 fc = m->frame_control;
	const u8 *p = s->data + 24;
	unsigned n = s->len - 24;
	if (!ether_addr_equal(m->bssid, w->bssid) || w->state < WLAN_AUTH)
		return;
	if (s->mark == RXM_FORGED) {
		if (n >= 2)
			mfp_forged(w, get_unaligned_le16(p));
		return;
	}
	if (ieee80211_is_auth(fc) && w->state == WLAN_AUTH && n >= 6) {
		enum wlan_why why;
		u16 code;
		switch (auth_got(w, get_unaligned_le16(p), get_unaligned_le16(p + 2),
				 get_unaligned_le16(p + 4), p + 6, n - 6, &why, &code)) {
		case AUTH_WAIT:
			return;
		case AUTH_BAD:
			sta_stop(w, why, code, false);
			return;
		case AUTH_NEXT:
			w->tries = 0;
			wiphy_delayed_work_queue(w->hw.wiphy, &w->timer,
						 msecs_to_jiffies(auth_ms(w)));
			return;
		case AUTH_GOOD:
			break;
		}
		w->ops->sta_state(&w->hw, w->vif, w->sta, IEEE80211_STA_NONE, IEEE80211_STA_AUTH);
		w->tries = 0;
		state(w, WLAN_ASSOC, WHY_NONE, 0);
		send_assoc(w);
		wiphy_delayed_work_queue(w->hw.wiphy, &w->timer, msecs_to_jiffies(TRY_MS));
	} else if ((ieee80211_is_assoc_resp(fc) || ieee80211_is_reassoc_resp(fc)) &&
		   w->state == WLAN_ASSOC && n >= 6) {
		u16 st = get_unaligned_le16(p + 2), aid = get_unaligned_le16(p + 4) & 0x3fff;
		struct wlan_elems e;
		if (w->comeback)
			return;
		if (st == WLAN_STATUS_ASSOC_REJECTED_TEMPORARILY) {
			wlan_elems(p + 6, n - 6, &e);
			u32 tu = e.timeout.d && e.timeout.d[0] == WLAN_TIMEOUT_ASSOC_COMEBACK
					 ? get_unaligned_le32(e.timeout.d + 1)
					 : 0;
			if (tu && tu < 4000 && w->backs++ < 2) {
				printk_("",
					"the access point still has a protected connection of ours "
					"and asks us to wait %u TU",
					tu);
				w->comeback = 1;
				wiphy_delayed_work_queue(w->hw.wiphy, &w->timer,
							 msecs_to_jiffies(tu * 1024 / 1000 + 10));
				return;
			}
		}
		if (st == 53 && w->pmksa_used) {
			if (auth_anew(w))
				sta_stop(w, WHY_ASSOC_REFUSED, st, false);
			return;
		} /* "invalid PMKID": it has forgotten our kept key: the whole SAE */
		if (st) {
			sta_stop(w, WHY_ASSOC_REFUSED, st, false);
			return;
		}
		if (!aid || aid > IEEE80211_MAX_AID) {
			sta_stop(w, WHY_ASSOC_REFUSED, 0, true);
			return;
		}
		wiphy_delayed_work_cancel(w->hw.wiphy, &w->timer);
		associated(w, p + 6, n - 6, aid);
	} else if ((ieee80211_is_deauth(fc) ||
		    (ieee80211_is_disassoc(fc) && w->state >= WLAN_ASSOC)) &&
		   n >= 2) {
		u16 why = get_unaligned_le16(p);
		sta_stop(w,
			 w->state == WLAN_KEYS && w->secure && w->m1_seen ? WHY_KEYS
									  : WHY_SENT_AWAY,
			 why, false);
	} else if (ieee80211_is_action(fc)) {
		mfp_action(w, p, n);
		ba_action(w, p, n);
		csa_action(w, p, n);
	}
}

static void rx_work(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, rx_wk);
	struct sk_buff *s;
	while ((s = skb_dequeue(&w->rxq))) {
		if (s->protocol == htons(ETH_P_PAE))
			keyframe(w, s);
		else
			gotmgmt(w, s);
		kfree_skb(s);
	}
}

/* ---- connecting ---- */
static int security(struct wlan *w, const struct wlan_elems *e, const struct wlan_join *j)
{
	struct rsn_info r;
	struct supp *s = &w->supp;
	bool have = j->has_pmk || j->pw_len, mfp;
	memset(s, 0, sizeof(*s));
	w->secure = have;
	if (!have)
		return w->ap->b.capability & WLAN_CAPABILITY_PRIVACY ||
				       w->ap->band == NL80211_BAND_6GHZ
			       ? -EACCES
			       : 0;
	if (!e->rsn.d || !rsn_parse(e->rsn.d, e->rsn.n, &r) ||
	    !(s->akm = wlan_akm(&r, j, w->ap->band, &mfp)))
		return -EPROTONOSUPPORT;
	s->mfp = mfp;
	ether_addr_copy(s->aa, w->ap->b.bssid);
	ether_addr_copy(s->spa, w->vif->addr);
	if (s->akm != AKM_SAE) {
		if (j->has_pmk)
			memcpy(s->pmk, j->pmk, 32);
		else
			wpa_psk((const char *)j->pw, j->pw_len, j->ssid, j->ssid_len, s->pmk);
	}
	memcpy(s->ap_rsn, e->rsn.d - 2, e->rsn.n + 2);
	s->ap_rsn_len = e->rsn.n + 2;
	if (e->rsnx.d) {
		memcpy(s->ap_rsnx, e->rsnx.d - 2, e->rsnx.n + 2);
		s->ap_rsnx_len = e->rsnx.n + 2;
		if (s->akm == AKM_SAE) {
			memcpy(s->own_rsnx, "\xf4\x01\x20", 3);
			s->own_rsnx_len = 3;
		}
	} /* "we can do hash to element"; said only to those who speak of such things themselves, as
	     wpa_supplicant */
	supp_start(s);
	return 0;
}

static int connect(struct wlan *w, const struct wlan_join *j)
{
	struct ieee80211_vif *v = w->vif;
	struct ieee80211_bss_conf *b = &v->bss_conf;
	struct ieee80211_supported_band *sb;
	struct ieee80211_sta *s;
	struct ieee80211_chanctx_conf *c;
	struct wlan_elems e;
	int r;
	u32 basic;
	if (!w->active)
		return -ENETDOWN;
	if (w->broken)
		return -EIO;
	if (!j->ssid_len || j->ssid_len > 32)
		return -EINVAL;
	sta_stop(w, WHY_ASKED, 0, !j->re);
	if (w->scanning)
		scan_end(w);
	w->ap = scan_find(w, j);
	if (!w->ap)
		return -ENOENT;
	w->jn = *j;
	crypto_wipe(w->jn.pmk, 32);
	w->comeback = w->backs = 0;
	wlan_elems(w->ap->ies->data, w->ap->ies->len, &e);
	sb = w->hw.wiphy->bands[w->ap->band];
	/* The country came from the access point that we leave for this one (macOS tells both one
	 * after the other). If the new one names the same, it stays, as in Linux, where the new
	 * authentication comes before the old connection ends. Else the card's own rules count
	 * again, and the channel must be allowed by them */
	if (w->left_t && osal_ns() - w->left_t < 500000000ull) {
		if (e.country.d && !(e.country.n & 1) && !memcmp(e.country.d, w->left_cc, 2))
			reg_country(w, e.country.d);
		reg_now(w);
	}
	if (w->ap->b.channel->flags & IEEE80211_CHAN_DISABLED) {
		r = -EPERM;
		goto bad;
	} /* heard while the country allowed the channel */
	if (sb->band == NL80211_BAND_6GHZ && !caps_he_ok(&e, sb)) {
		r = -EPROTONOSUPPORT;
		goto bad;
	}
	r = security(w, &e, j);
	if (r)
		goto bad;
	w->m1_seen = false;
	w->tries = 0;
	w->renewed[0] = w->renewed[1] = 0;
	w->wme = e.wmm.d && w->hw.queues >= 4;
	r = -ENOMEM;
	s = osal_alloc(sizeof(*s) + w->hw.sta_data_size);
	c = osal_alloc(sizeof(*c) + w->hw.chanctx_data_size);
	if (!s || !c) {
		kfree(s);
		kfree(c);
		goto bad;
	}
	for (int i = 0; i < IEEE80211_NUM_TIDS; i++) {
		struct wtxq *q = txq_new(w, s, i);
		if (!q) {
			sta_free(w, s);
			kfree(c);
			goto bad;
		}
		s->txq[i] = &q->t;
	}
	ether_addr_copy(w->bssid, w->ap->b.bssid);
	ether_addr_copy(s->addr, w->bssid);
	s->deflink.sta = s;
	ether_addr_copy(s->deflink.addr, w->bssid);
	rcu_assign_pointer(s->link[0], &s->deflink);
	s->cur = &s->deflink.agg;
	s->deflink.rx_nss = 1;
	s->deflink.supp_rates[sb->band] = caps_peer_rates(&e, sb, &basic);
	s->max_rx_aggregation_subframes = w->hw.max_rx_aggregation_subframes;
	s->deflink.agg.max_amsdu_len = IEEE80211_MAX_MPDU_LEN_HT_BA;
	b->bssid = w->bssid;
	b->bss = &w->ap->b;
	b->beacon_int = max_t(u16, w->ap->b.beacon_interval, 10);
	b->basic_rates = basic ?: 1;
	b->sync_tsf = w->ap->ies->tsf;
	b->use_short_slot = sb->band != NL80211_BAND_2GHZ ||
			    w->ap->b.capability & WLAN_CAPABILITY_SHORT_SLOT_TIME;
	b->use_short_preamble = w->ap->b.capability & WLAN_CAPABILITY_SHORT_PREAMBLE;
	b->dtim_period = 0;
	b->txpower = w->ap->b.channel->max_power;
	b->nontransmitted = w->ap->from_other;
	ether_addr_copy(w->beaconer, w->ap->from_other ? w->ap->from : w->bssid);
	if (b->nontransmitted) {
		ether_addr_copy(b->transmitter_bssid, w->ap->from);
		b->bssid_index = w->ap->index;
		b->bssid_indicator = w->ap->most;
	} else {
		eth_zero_addr(b->transmitter_bssid);
		b->bssid_index = b->bssid_indicator = 0;
	}
	ether_addr_copy(v->cfg.ap_addr, w->bssid);
	memcpy(v->cfg.ssid, j->ssid, j->ssid_len);
	v->cfg.ssid_len = j->ssid_len;
	if (sb->band == NL80211_BAND_6GHZ &&
	    e.he_op.d) { /* how strong a client may send. "Standard power" would need the limits in
			    the beacon (TPE), which are not read yet: then as indoors */
		const struct ieee80211_he_6ghz_oper *o =
			ieee80211_he_6ghz_oper((const void *)e.he_op.d);
		if (o)
			b->power_type =
				cfg80211_6ghz_power_type(o->control, w->ap->b.channel->flags);
		if (b->power_type == IEEE80211_REG_SP_AP)
			b->power_type = IEEE80211_REG_LPI_AP;
	}
	w->he = caps_he_ok(&e, sb);
	w->bcn = 0;
	caps_chandef(w, &e, w->ap->b.channel, &b->chanreq.oper);
	c->def = c->min_def = c->ap = b->chanreq.oper;
	c->radio_idx = -1;
	c->rx_chains_static = c->rx_chains_dynamic = 2;
	w->ctx = c;
	r = w->ops->add_chanctx(&w->hw, c);
	if (r) {
		sta_free(w, s);
		kfree(c);
		w->ctx = NULL;
		goto bad;
	}
	r = w->ops->assign_vif_chanctx(&w->hw, v, b, c);
	if (r) {
		w->ops->remove_chanctx(&w->hw, c);
		sta_free(w, s);
		shim_kfree_rcu(c);
		w->ctx = NULL;
		goto bad;
	}
	rcu_assign_pointer(b->chanctx_conf, c);
	w->ops->link_info_changed(
		&w->hw, v, b, BSS_CHANGED_BSSID | BSS_CHANGED_BASIC_RATES | BSS_CHANGED_BEACON_INT);
	memset(w->dup, 0xff, sizeof(w->dup));
	spin_lock(&w->l);
	WRITE_ONCE(w->sta, s);
	spin_unlock(&w->l);
	r = w->ops->sta_state(&w->hw, v, s, IEEE80211_STA_NOTEXIST, IEEE80211_STA_NONE);
	if (r) {
		sta_down(w, IEEE80211_STA_NONE);
		return r;
	}
	WRITE_ONCE(w->state, WLAN_AUTH); /* before the first frame: the answer comes at once, and is
					    kept until the lock is free */
	r = auth_begin(w, w->ap->band == NL80211_BAND_6GHZ ||
				  (e.rsnx.d && e.rsnx.d[0] & WLAN_RSNX_CAPA_SAE_H2E));
	if (!r)
		r = make_assoc(w, &e);
	if (r) {
		WRITE_ONCE(w->state, WLAN_IDLE);
		sta_down(w, IEEE80211_STA_NONE);
		skb_queue_purge(&w->rxq);
		return r;
	}
	state(w, WLAN_AUTH, WHY_NONE, 0);
	wiphy_delayed_work_queue(w->hw.wiphy, &w->timer, msecs_to_jiffies(auth_ms(w)));
	return 0;
bad:
	reg_country(w, NULL);
	if (w->ap) {
		kfree(w->ap->ies);
		kfree(w->ap);
		w->ap = NULL;
	}
	crypto_wipe(&w->supp, sizeof(w->supp));
	auth_down(w);
	w->secure = w->wme = false;
	return r;
}

int wlan_connect(struct wlan *w, const struct wlan_join *j)
{
	wiphy_lock(w->hw.wiphy);
	int r = connect(w, j);
	wiphy_unlock(w->hw.wiphy);
	return r;
}

void wlan_leave(struct wlan *w)
{
	wiphy_lock(w->hw.wiphy);
	sta_stop(w, WHY_ASKED, 0, true);
	wiphy_unlock(w->hw.wiphy);
}

/* ---- the interface ---- */
void sta_work_init(struct wlan *w)
{
	spin_lock_init(&w->l);
	for (int i = 0; i < 4; i++)
		INIT_LIST_HEAD(&w->sched[i]);
	skb_queue_head_init(&w->rxq);
	wiphy_work_init(&w->rx_wk, rx_work);
	wiphy_work_init(&w->leave_wk, leave_work);
	wiphy_delayed_work_init(&w->timer, timer);
	wiphy_delayed_work_init(&w->watch, watch);
	wiphy_delayed_work_init(&w->csa_wk, csa_work);
	scan_init(w);
	ba_init(w);
	mfp_init(w);
	wiphy_work_init(&w->bcn_wk, bcn_work);
}

int wlan_up(struct wlan *w, const struct wlan_events *ev)
{
	struct ieee80211_hw *hw = &w->hw;
	struct ieee80211_vif *v;
	struct wtxq *q;
	int r;
	unsigned flt = 0;
	static const u8 none[6];
	wiphy_lock(hw->wiphy);
	r = -EALREADY;
	if (w->active)
		goto out;
	r = -ERFKILL;
	if (w->rf_off)
		goto out;
	r = -ENOMEM;
	v = osal_alloc(sizeof(*v) + hw->vif_data_size);
	if (!v)
		goto out;
	w->ev = *ev;
	w->stopped = w->full = w->broken = false;
	ether_addr_copy(w->mac, hw->wiphy->perm_addr);
	v->type = NL80211_IFTYPE_STATION;
	ether_addr_copy(v->addr, w->mac);
	v->addr_valid = true;
	v->bss_conf.vif = v;
	ether_addr_copy(v->bss_conf.addr, w->mac);
	v->bss_conf.bssid = none;
	v->bss_conf.power_type = IEEE80211_REG_UNSET_AP;
	v->bss_conf.txpower = 20;
	v->cab_queue = IEEE80211_INVAL_HW_QUEUE;
	for (int i = 0; i < 4; i++)
		v->hw_queue[i] = i;
	rcu_assign_pointer(v->link_conf[0], &v->bss_conf);
	w->vif = v;
	q = txq_new(w, NULL, 0);
	if (!q)
		goto bad;
	v->txq = &q->t;
	r = w->ops->start(hw);
	if (r)
		goto bad;
	w->running = true;
	r = w->ops->add_interface(hw, v);
	if (r)
		goto stop;
	w->active = true;
	w->ops->configure_filter(hw, 0, &flt, 0);
	w->ops->link_info_changed(hw, v, &v->bss_conf,
				  BSS_CHANGED_ERP_CTS_PROT | BSS_CHANGED_ERP_PREAMBLE |
					  BSS_CHANGED_ERP_SLOT);
	wmm_set(w, NULL);
	state(w, WLAN_IDLE, WHY_NONE, 0);
	r = 0;
	goto out;
stop:
	w->ops->stop(hw, false);
	w->running = false;
bad:
	w->vif = NULL;
	txq_free(w, v->txq);
	shim_kfree_rcu(v);
out:
	wiphy_unlock(hw->wiphy);
	return r;
}

void wlan_down(struct wlan *w)
{
	struct ieee80211_vif *v = w->vif;
	wiphy_lock(w->hw.wiphy);
	if (w->active) {
		sta_stop(w, WHY_ASKED, 0, true);
		if (w->scanning)
			scan_end(w);
		w->active = false;
		cancel_delayed_work_sync(&w->ro_wk);
		state(w, WLAN_DOWN, WHY_ASKED, 0);
		w->ops->remove_interface(&w->hw, v);
		w->ops->stop(&w->hw, false);
		w->running = false;
		wiphy_work_cancel(w->hw.wiphy, &w->rx_wk);
		skb_queue_purge(&w->rxq);
		wiphy_work_cancel(w->hw.wiphy, &w->bcn_wk);
		spin_lock(&w->l);
		kfree(w->bcn_ies);
		w->bcn_ies = NULL;
		spin_unlock(&w->l);
		w->vif = NULL;
		txq_free(w, v->txq);
		shim_kfree_rcu(v);
		scan_flush(w);
		auth_forget_all(w);
	}
	wiphy_unlock(w->hw.wiphy);
}

/* ---- what the driver asks for ---- */
struct ieee80211_sta *ieee80211_find_sta(struct ieee80211_vif *v, const u8 *a)
{
	struct wlan *w = wlan_the;
	struct ieee80211_sta *s = w ? READ_ONCE(w->sta) : NULL;
	return s && ether_addr_equal(s->addr, a) ? s : NULL;
}

void ieee80211_iterate_active_interfaces_atomic(struct ieee80211_hw *h, u32 f,
						void (*it)(void *, u8 *, struct ieee80211_vif *),
						void *d)
{
	struct wlan *w = hw_to_wlan(h);
	struct ieee80211_vif *v = READ_ONCE(w->vif);
	if (v && READ_ONCE(w->active))
		it(d, v->addr, v);
}

void ieee80211_iterate_stations_atomic(struct ieee80211_hw *h,
				       void (*it)(void *, struct ieee80211_sta *), void *d)
{
	struct ieee80211_sta *s = READ_ONCE(hw_to_wlan(h)->sta);
	if (s)
		it(d, s);
}

void ieee80211_iter_keys_rcu(struct ieee80211_hw *h, struct ieee80211_vif *v,
			     void (*it)(struct ieee80211_hw *, struct ieee80211_vif *,
					struct ieee80211_sta *, struct ieee80211_key_conf *,
					void *),
			     void *d)
{
	struct wlan *w = hw_to_wlan(h);
	struct wkey *k = READ_ONCE(w->ptk);
	if (k)
		it(h, w->vif, w->sta, k->c, d);
	for (int i = 0; i < 4; i++)
		if ((k = READ_ONCE(w->gtk[i])))
			it(h, w->vif, NULL, k->c, d);
	for (int i = 0; i < 2; i++)
		if ((k = READ_ONCE(w->igtk[i])) && k->in_hw)
			it(h, w->vif, NULL, k->c, d);
}
