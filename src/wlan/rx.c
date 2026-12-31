// SPDX-License-Identifier: GPL-2.0-only
/* Receiving. Everything here comes from strangers: each length is checked before what lies behind
 * it is read. */
#include "wlan.h"

static bool snap(const u8 *p)
{
	return ether_addr_equal(p, bridge_tunnel_header) ||
	       (ether_addr_equal(p, rfc1042_header) && get_unaligned_be16(p + 6) != ETH_P_AARP &&
		get_unaligned_be16(p + 6) != ETH_P_IPX);
}

static void eapol(struct wlan *w, struct sk_buff *s)
{
	if (skb_queue_len(&w->rxq) > 64) {
		w->rx_bad++;
		kfree_skb(s);
		return;
	}
	skb_queue_tail(&w->rxq, s);
	wiphy_work_queue(w->hw.wiphy, &w->rx_wk);
}

/* one ethernet frame: da, sa, and the rest from its LLC header on. s: whose data begins at p, if it
 * may be used itself */
static void up(struct wlan *w, const u8 *da, const u8 *sa, const u8 *p, unsigned n, bool enc)
{
	struct sk_buff *o;
	u16 type;
	u8 *e;
	bool conv = n >= 8 && snap(p);
	if (!conv && n < 3) {
		w->rx_bad++;
		return;
	}
	type = conv ? get_unaligned_be16(p + 6) : n;
	if (conv) {
		p += 8;
		n -= 8;
	}
	if (type == ETH_P_PAE) {
		if (!is_multicast_ether_addr(da) && ether_addr_equal(da, w->vif->addr) &&
		    ether_addr_equal(sa, w->bssid) && w->state >= WLAN_ASSOC) {
			o = alloc_skb(n, GFP_ATOMIC);
			if (o) {
				skb_put_data(o, p, n);
				o->protocol = htons(ETH_P_PAE);
				o->mark = enc;
				eapol(w, o);
			}
		}
		return;
	}
	if (!READ_ONCE(w->port) || (w->secure && !enc)) {
		w->rx_plain++;
		return;
	} /* the door is closed, or a frame in the clear in a protected network */
	if (!is_multicast_ether_addr(da) && !ether_addr_equal(da, w->vif->addr)) {
		w->rx_bad++;
		return;
	}
	if (is_multicast_ether_addr(da) && ether_addr_equal(sa, w->vif->addr))
		return; /* our own, repeated by the access point */
	o = alloc_skb(n + 14 + 2, GFP_ATOMIC);
	if (!o)
		return;
	skb_reserve(o, 2);
	e = skb_put(o, 14);
	memcpy(e, da, 6);
	memcpy(e + 6, sa, 6);
	put_unaligned_be16(type, e + 12);
	skb_put_data(o, p, n);
	w->rx_ok++;
	if (w->ev.rx)
		w->ev.rx(w->ev.arg, o);
	else
		kfree_skb(o);
}

/* first part of a data frame: is it for us, from our access point, and is it its turn? true:
 * somebody else has it now */
static bool data(struct wlan *w, struct sk_buff *s)
{
	const struct ieee80211_hdr *h = (const void *)s->data;
	__le16 fc = h->frame_control;
	unsigned hl = ieee80211_hdrlen(fc);
	int tid = IEEE80211_NUM_TIDS;
	bool mc;
	if (w->state < WLAN_ASSOC || s->len < hl)
		return false;
	if (!ieee80211_has_fromds(fc) || ieee80211_has_tods(fc) ||
	    !ether_addr_equal(h->addr2, w->bssid))
		return false; /* only from our access point */
	mc = is_multicast_ether_addr(h->addr1);
	if (!mc && !ether_addr_equal(h->addr1, w->vif->addr))
		return false;
	w->last_rx = osal_ns();
	if (!ieee80211_is_data_present(fc))
		return false;
	if (ieee80211_has_morefrags(fc) || h->seq_ctrl & cpu_to_le16(IEEE80211_SCTL_FRAG)) {
		w->rx_bad++;
		return false;
	} /* pieces: old attacks, no use today */
	if (ieee80211_is_data_qos(fc)) {
		tid = *ieee80211_get_qos_ctl((struct ieee80211_hdr *)h) &
		      IEEE80211_QOS_CTL_TID_MASK;
		if (tid > 7) {
			w->rx_bad++;
			return false;
		}
	}
	if (!mc) {
		u16 q = le16_to_cpu(h->seq_ctrl);
		if (ieee80211_has_retry(fc) && w->dup[tid] == q) {
			w->rx_dup++;
			return false;
		}
		w->dup[tid] = q;
	}
	if (!mc && tid < 8) {
		u8 ack = *ieee80211_get_qos_ctl((struct ieee80211_hdr *)h) &
			 IEEE80211_QOS_CTL_ACK_POLICY_MASK;
		if (ack == IEEE80211_QOS_CTL_ACK_POLICY_BLOCKACK && !READ_ONCE(w->brx[tid]))
			ba_stranger(w, tid);
		if (ack != IEEE80211_QOS_CTL_ACK_POLICY_NOACK &&
		    ba_order(w, s, tid, le16_to_cpu(h->seq_ctrl) >> 4))
			return true;
	}
	rx_frame(w, s);
	return true;
}

/* second part, in the right order: decrypted, not a repetition, unpacked. Frees the frame */
static void unpack(struct wlan *w, struct sk_buff *s, const struct ieee80211_rx_status *st);

void rx_frame(struct wlan *w, struct sk_buff *s)
{
	const struct ieee80211_rx_status st = *IEEE80211_SKB_RXCB(s);
	unpack(w, s, &st);
	kfree_skb(s);
}

static void unpack(struct wlan *w, struct sk_buff *s, const struct ieee80211_rx_status *st)
{
	const struct ieee80211_hdr *h = (const void *)s->data;
	__le16 fc = h->frame_control;
	unsigned hl = ieee80211_hdrlen(fc), n = s->len;
	const u8 *p;
	u8 da[6], sa[6];
	bool mc = is_multicast_ether_addr(h->addr1), enc = ieee80211_has_protected(fc),
	     amsdu = false;
	int tid = IEEE80211_NUM_TIDS;
	if (w->state < WLAN_ASSOC)
		return;
	if (ieee80211_is_data_qos(fc)) {
		const u8 *c = ieee80211_get_qos_ctl((struct ieee80211_hdr *)h);
		tid = c[0] & IEEE80211_QOS_CTL_TID_MASK;
		amsdu = c[0] & IEEE80211_QOS_CTL_A_MSDU_PRESENT;
	}
	memcpy(da, h->addr1, 6);
	memcpy(sa, h->addr3, 6);
	p = s->data + hl;
	n -= hl;
	if (enc) {
		struct wkey *k;
		u64 pn;
		int id;
		if (!(st->flag & RX_FLAG_DECRYPTED) || n < 8 + 8 + 1 || !(p[3] & 0x20)) {
			w->rx_bad++;
			return;
		}
		id = p[3] >> 6;
		k = mc ? READ_ONCE(w->gtk[id]) : id ? NULL : READ_ONCE(w->ptk);
		if (!k) {
			w->rx_bad++;
			return;
		}
		pn = (u64)p[7] << 40 | (u64)p[6] << 32 | (u64)p[5] << 24 | (u64)p[4] << 16 |
		     (u64)p[1] << 8 | p[0];
		if (pn <= k->pn[tid]) {
			w->rx_replay++;
			return;
		}
		k->pn[tid] = pn;
		p += 8;
		n -= 16;
	}
	if (!amsdu) {
		up(w, da, sa, p, n, enc);
		return;
	}
	if (mc) {
		w->rx_bad++;
		return;
	}
	/* several frames in one: da, sa, length, data, filled up to a multiple of 4. The first
	 * address may not be an LLC header: then somebody flipped the unprotected bit */
	if (n >= 6 && ether_addr_equal(p, rfc1042_header)) {
		w->rx_bad++;
		return;
	}
	while (n >= 14) {
		unsigned l = get_unaligned_be16(p + 12), pad;
		if (l > n - 14) {
			w->rx_bad++;
			return;
		}
		if (!is_multicast_ether_addr(p) || ether_addr_equal(da, w->vif->addr))
			up(w, p, p + 6, p + 14, l, enc);
		pad = (4 - ((14 + l) & 3)) & 3;
		if (14 + l + pad >= n)
			break;
		p += 14 + l + pad;
		n -= 14 + l + pad;
	}
}

void ieee80211_rx_napi(struct ieee80211_hw *hw, struct ieee80211_sta *t, struct sk_buff *s,
		       struct napi_struct *napi)
{
	struct wlan *w = hw_to_wlan(hw);
	const struct ieee80211_rx_status st = *IEEE80211_SKB_RXCB(s);
	const struct ieee80211_mgmt *m = (const void *)s->data;
	__le16 fc;
	if (!READ_ONCE(w->active) || st.flag & RX_FLAG_FAILED_FCS_CRC || s->len < 4 + 10)
		goto out; /* the shortest frame there is, with its check sum */
	skb_trim(s, s->len - 4);
	fc = m->frame_control;
	if (fc & cpu_to_le16(IEEE80211_FCTL_VERS))
		goto out;
	if (ieee80211_is_data(fc)) {
		if (s->len >= 24 && data(w, s))
			return;
		goto out;
	}
	if (ieee80211_is_back_req(fc)) {
		if (w->state >= WLAN_KEYS && s->len >= 20 &&
		    ether_addr_equal(s->data + 4, w->vif->addr) &&
		    ether_addr_equal(s->data + 10, w->bssid))
			ba_bar(w, s->data, s->len);
		goto out;
	}
	if (!ieee80211_is_mgmt(fc) || s->len < 24 || fc & cpu_to_le16(IEEE80211_FCTL_MOREFRAGS))
		goto out;
	if (ieee80211_has_order(fc)) {
		if (s->len < 28)
			goto out;
		memmove(s->data + 4, s->data, 24);
		skb_pull(s, 4);
		m = (const void *)s->data;
		((struct ieee80211_hdr *)s->data)->frame_control &=
			~cpu_to_le16(IEEE80211_FCTL_ORDER);
		fc = m->frame_control;
	} /* a control field between the header and the body (Wi-Fi 6) */
	if (ieee80211_is_beacon(fc) || ieee80211_is_probe_resp(fc)) {
		if (s->len < offsetof(struct ieee80211_mgmt, u.beacon.variable))
			goto out;
		if (w->state >= WLAN_ASSOC && ether_addr_equal(m->bssid, w->beaconer)) {
			w->last_rx = osal_ns();
			w->beacons += ieee80211_is_beacon(fc);
			if (ieee80211_is_beacon(fc)) {
				struct ieee80211_channel *c =
					ieee80211_get_channel(hw->wiphy, st.freq);
				size_t o = offsetof(struct ieee80211_mgmt, u.beacon.variable);
				if (c)
					sta_csa(w, c, s->data + o, s->len - o);
				sta_beacon(w, s->data + o, s->len - o);
			}
		}
		scan_beacon(w, s, &st);
		goto out;
	}
	if (w->state < WLAN_AUTH || !ether_addr_equal(m->bssid, w->bssid) ||
	    !ether_addr_equal(m->sa, w->bssid))
		goto out;
	if (!ether_addr_equal(m->da, w->vif->addr) &&
	    !(is_multicast_ether_addr(m->da) &&
	      (ieee80211_is_deauth(fc) || ieee80211_is_disassoc(fc))))
		goto out;
	switch (mfp_check(w, s, &st)) {
	case MFP_DROP:
		goto out;
	case MFP_FORGED:
		s->mark = RXM_FORGED;
		break;
	case MFP_GOOD:
		s->mark = 0;
		break;
	}
	s->protocol = 0;
	eapol(w, s);
	return;
out:
	kfree_skb(s);
}
