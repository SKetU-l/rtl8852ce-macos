/*
 * Protected management frames (802.11w): which of them are believed, the group's check sum
 * (BIP-CMAC-128), and SA Query
 *
 * The rules for received frames are mac80211's (net/mac80211/rx.c, ieee80211_drop_unencrypted_mgmt,
 * and wpa.c; GPL-2.0). The SA Query procedure is wpa_supplicant's (wpa_supplicant/sme.c), the BIP
 * check sum wlantest's (wlantest/bip.c): Copyright (c) 2009-2010, Jouni Malinen <j@w1.fi> Copyright
 * (c) 2010-2012, Jouni Malinen <j@w1.fi> This software may be distributed under the terms of the
 * BSD license. See LICENSE.hostap for more details.
 */
#include "wlan.h"
#include "crypto.h"
#define TU(n) msecs_to_jiffies(((n) * 1024 + 999) / 1000)
#define SA_QUERY_MAX_TU 1000
#define SA_QUERY_RETRY_TU 201

/* MIC = L(AES-128-CMAC(FC(masked) A1 A2 A3 || body with the MIC as zero), 0, 64); f ends with the
 * MMIE */
void bip_mic(const u8 key[16], const u8 *f, size_t n, u8 mic[8])
{
	static const u8 zero[8];
	u8 fc[2], m[16];
	struct wbuf b[4] = {{fc, 2}, {f + 4, 18}, {f + 24, n - 24 - 8}, {zero, 8}};
	put_unaligned_le16(get_unaligned_le16(f) & ~(IEEE80211_FCTL_RETRY | IEEE80211_FCTL_PM |
						     IEEE80211_FCTL_MOREDATA),
			   fc);
	aes_cmac(key, b, 4, m);
	memcpy(mic, m, 8);
}

static u64 pn48(const u8 *p)
{
	u64 r = 0;
	for (int i = 5; i >= 0; i--)
		r = r << 8 | p[i];
	return r;
} /* the lowest byte first */

/* From the receive thread: a management frame for us or for all, from our access point, 24 bytes or
 * longer. What the frame is worth; MFP_GOOD: what protected it is taken off */
enum mfp_verdict mfp_check(struct wlan *w, struct sk_buff *s, const struct ieee80211_rx_status *st)
{
	struct ieee80211_hdr *h = (void *)s->data;
	__le16 fc = h->frame_control;
	bool mc = is_multicast_ether_addr(h->addr1),
	     leave = ieee80211_is_deauth(fc) || ieee80211_is_disassoc(fc);
	struct wkey *k = READ_ONCE(w->ptk);
	if (ieee80211_has_protected(fc)) { /* one of ours: the card has decrypted it; number and
					      check sum still stand around it */
		const u8 *p = s->data + 24;
		u64 pn;
		if (mc || !READ_ONCE(w->mfp) || !k || !(st->flag & RX_FLAG_DECRYPTED) ||
		    s->len < 24 + 8 + 8 + 1 || (p[3] & 0xe0) != 0x20) {
			w->rx_bad++;
			return MFP_DROP;
		}
		pn = (u64)p[7] << 40 | (u64)p[6] << 32 | (u64)p[5] << 24 | (u64)p[4] << 16 |
		     (u64)p[1] << 8 | p[0];
		if (pn <= k->pn[PN_MGMT]) {
			w->rx_replay++;
			return MFP_DROP;
		}
		k->pn[PN_MGMT] = pn;
		memmove(s->data + 8, s->data, 24);
		skb_pull(s, 8);
		skb_trim(s, s->len - 8);
		h = (void *)s->data;
		h->frame_control &= ~cpu_to_le16(IEEE80211_FCTL_PROTECTED);
		w->rx_protected++;
		return MFP_GOOD;
	}
	if (!READ_ONCE(w->mfp) || !_ieee80211_is_robust_mgmt_frame(h))
		return s->len < 25 && ieee80211_is_action(fc) ? MFP_DROP : MFP_GOOD;
	if (!mc) {
		if (leave && !k)
			return MFP_GOOD; /* during the key handshake nobody has keys yet */
		w->rx_unprot++;
		return leave ? MFP_FORGED : MFP_DROP;
	}
	/* for all: no encryption, but a check sum with the group's management key in an element at
	 * the end */
	{
		const struct ieee80211_mmie *e = (void *)(s->data + s->len - sizeof(*e));
		struct wkey *g;
		u8 mic[8];
		u64 pn;
		u16 id;
		if (s->len < 24 + 1 + sizeof(*e) || e->element_id != WLAN_EID_MMIE ||
		    e->length != sizeof(*e) - 2) {
			w->rx_unprot++;
			return leave ? MFP_FORGED : MFP_DROP;
		}
		id = le16_to_cpu(e->key_id);
		g = id == 4 || id == 5 ? READ_ONCE(w->igtk[id - 4]) : NULL;
		if (!g) {
			w->rx_bad++;
			return MFP_DROP;
		}
		pn = pn48(e->sequence_number);
		if (pn <= g->pn[0]) {
			w->rx_replay++;
			return MFP_DROP;
		}
		bip_mic(g->c->key, s->data, s->len, mic);
		if (!crypto_same(mic, e->mic, 8)) {
			w->rx_bad++;
			return MFP_DROP;
		}
		g->pn[0] = pn;
		skb_trim(s, s->len - sizeof(*e));
		w->rx_protected++;
		return MFP_GOOD;
	}
}

/* ---- SA Query: somebody without the key says that the access point does not know us any more.
 * Perhaps it is true (it was started anew): we ask it, protected; without an answer within a second
 * the connection is over ---- */
static void send_query(struct wlan *w, u8 action, const u8 *id)
{
	struct sk_buff *s;
	u8 *p;
	if (!sta_frame(w, &s, IEEE80211_STYPE_ACTION, 4))
		return;
	p = skb_put(s, 4);
	p[0] = WLAN_CATEGORY_SA_QUERY;
	p[1] = action;
	memcpy(p + 2, id, 2);
	tx_mgmt(w, s);
}

static void query_timer(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, sq_wk.work);
	if (w->state != WLAN_RUN || !w->mfp) {
		w->sq_n = 0;
		return;
	}
	if (w->sq_n && osal_ns() - w->sq_t > SA_QUERY_MAX_TU * 1024000ull) {
		printk_("", "the access point did not answer the SA Query");
		w->sq_n = 0;
		sta_stop(w, WHY_SENT_AWAY, WLAN_REASON_PREV_AUTH_NOT_VALID, true);
		return;
	}
	if (!w->sq_n)
		w->sq_t = osal_ns();
	if (w->sq_n < ARRAY_SIZE(w->sq_id)) {
		supp_random(w->sq_id[w->sq_n], 2);
		send_query(w, WLAN_ACTION_SA_QUERY_REQUEST, w->sq_id[w->sq_n++]);
	}
	wiphy_delayed_work_queue(wiphy, &w->sq_wk, TU(SA_QUERY_RETRY_TU));
}

void mfp_forged(struct wlan *w, u16 reason) /* an unprotected farewell */
{
	if (w->state != WLAN_RUN || !w->mfp ||
	    (reason != WLAN_REASON_CLASS2_FRAME_FROM_NONAUTH_STA &&
	     reason != WLAN_REASON_CLASS3_FRAME_FROM_NONASSOC_STA) ||
	    w->sq_n)
		return;
	if (w->sq_last && osal_ns() - w->sq_last < 10000000000ull)
		return;
	w->sq_last = osal_ns();
	printk_("", "an unprotected farewell (reason %u): not believed, the access point is asked",
		reason);
	query_timer(w->hw.wiphy, &w->sq_wk.work);
}

void mfp_action(struct wlan *w, const u8 *p,
		unsigned n) /* from the category on; has passed mfp_check */
{
	if (n < 4 || p[0] != WLAN_CATEGORY_SA_QUERY || w->state != WLAN_RUN || !w->mfp)
		return;
	if (p[1] == WLAN_ACTION_SA_QUERY_REQUEST) {
		send_query(w, WLAN_ACTION_SA_QUERY_RESPONSE, p + 2);
		return;
	}
	if (p[1] == WLAN_ACTION_SA_QUERY_RESPONSE)
		for (int i = 0; i < w->sq_n; i++)
			if (!memcmp(w->sq_id[i], p + 2, 2)) {
				wiphy_delayed_work_cancel(w->hw.wiphy, &w->sq_wk);
				w->sq_n = 0;
				w->sq_good++;
				printk_("", "the access point still knows us");
				return;
			}
}

void mfp_down(struct wlan *w)
{
	wiphy_delayed_work_cancel(w->hw.wiphy, &w->sq_wk);
	w->sq_n = 0;
	w->sq_last = 0;
	WRITE_ONCE(w->mfp, false);
}

void mfp_init(struct wlan *w)
{
	wiphy_delayed_work_init(&w->sq_wk, query_timer);
}
