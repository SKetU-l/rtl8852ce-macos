// SPDX-License-Identifier: GPL-2.0-only
/* Sending: ethernet frames become 802.11 frames and wait in one queue for each traffic class, from
 * which the driver takes them. */
#include "wlan.h"

struct wtxq *txq_new(struct wlan *w, struct ieee80211_sta *sta, u8 tid)
{
	static const u8 ac[8] = {IEEE80211_AC_BE, IEEE80211_AC_BK, IEEE80211_AC_BK,
				 IEEE80211_AC_BE, IEEE80211_AC_VI, IEEE80211_AC_VI,
				 IEEE80211_AC_VO, IEEE80211_AC_VO};
	struct wtxq *q = osal_alloc(sizeof(*q) + w->hw.txq_data_size);
	if (!q)
		return NULL;
	skb_queue_head_init(&q->q);
	INIT_LIST_HEAD(&q->sched);
	q->ac = ac[tid & 7];
	q->t.vif = w->vif;
	q->t.sta = sta;
	q->t.tid = tid;
	q->t.ac = q->ac;
	return q;
}

void txq_free(struct wlan *w, struct ieee80211_txq *t)
{
	struct wtxq *q;
	struct sk_buff_head all;
	struct sk_buff *s;
	if (!t)
		return;
	q = txq_wtxq(t);
	skb_queue_head_init(&all);
	spin_lock(&w->l);
	if (q->on) {
		list_del_init(&q->sched);
		q->on = false;
	}
	while ((s = __skb_dequeue(&q->q)))
		__skb_queue_tail(&all, s);
	q->bytes = 0;
	spin_unlock(&w->l);
	__skb_queue_purge(&all);
	shim_kfree_rcu(q);
}

void __ieee80211_schedule_txq(struct ieee80211_hw *h, struct ieee80211_txq *t, bool force)
{
	struct wlan *w = hw_to_wlan(h);
	struct wtxq *q = txq_wtxq(t);
	spin_lock(&w->l);
	if (!q->on && (force || !skb_queue_empty(&q->q)) && w->sta && q->t.sta == w->sta) {
		q->on = true;
		list_add_tail(&q->sched, &w->sched[q->ac]);
	}
	spin_unlock(&w->l);
}

void ieee80211_txq_schedule_start(struct ieee80211_hw *h, u8 ac)
{
	struct wlan *w = hw_to_wlan(h);
	spin_lock(&w->l);
	w->round[ac]++;
	spin_unlock(&w->l);
}

struct ieee80211_txq *ieee80211_next_txq(struct ieee80211_hw *h,
					 u8 ac) /* every queue once in a round */
{
	struct wlan *w = hw_to_wlan(h);
	struct wtxq *q;
	spin_lock(&w->l);
	q = w->stopped ? NULL : list_first_entry_or_null(&w->sched[ac], struct wtxq, sched);
	if (q && q->round == w->round[ac])
		q = NULL;
	if (q) {
		q->round = w->round[ac];
		q->on = false;
		list_del_init(&q->sched);
	}
	spin_unlock(&w->l);
	return q ? &q->t : NULL;
}

void ieee80211_txq_get_depth(struct ieee80211_txq *t, unsigned long *f, unsigned long *b)
{
	struct wtxq *q = txq_wtxq(t);
	if (f)
		*f = READ_ONCE(q->q.qlen);
	if (b)
		*b = READ_ONCE(q->bytes);
}

/* Several packets in one frame (A-MSDU), when the access point agreed to it and the rate is worth
 * it (the driver says how long: max_rc_amsdu_len). Takes what fits from the queue behind s; with
 * the lock. Linux does the same when the packets come in (ieee80211_amsdu_aggregate) */
static struct sk_buff *merge(struct wlan *w, struct wtxq *q, struct sk_buff *s)
{
	struct ieee80211_sta *t = q->t.sta;
	struct sk_buff *o, *x;
	int most, len, k = 0;
	const unsigned hl = 26;
	u8 *p;
	if (!t || q->t.tid > 7 || !w->btx[q->t.tid].amsdu || !t->cur || s->mark ||
	    s->protocol == htons(ETH_P_PAE) ||
	    !ieee80211_is_data_qos(((struct ieee80211_hdr *)s->data)->frame_control))
		return s;
	most = t->cur->max_amsdu_len;
	if (t->cur->max_rc_amsdu_len)
		most = min_t(int, most, t->cur->max_rc_amsdu_len);
	if (!t->deflink.vht_cap.vht_supported && !t->deflink.he_cap.has_he)
		most = min_t(int, most, IEEE80211_MAX_MPDU_LEN_HT_BA);
	most -= 8 + 8 + 4;
	len = hl + 14 + s->len - hl; /* CCMP and check sum belong to the frame's length */
	skb_queue_walk (&q->q, x) {
		int l = ALIGN(len - hl, 4) + hl + 14 + x->len - hl;
		if (l > most || x->mark || x->protocol == htons(ETH_P_PAE))
			break;
		len = l;
		k++;
	}
	if (!k || !(o = tx_new(w, len)))
		return s;
	memcpy(o->cb, s->cb, sizeof(o->cb));
	o->priority = s->priority;
	o->protocol = s->protocol;
	skb_set_queue_mapping(o, s->queue_mapping);
	p = skb_put(o, len);
	memcpy(p, s->data, hl);
	ether_addr_copy(((struct ieee80211_hdr *)p)->addr3, w->bssid);
	*ieee80211_get_qos_ctl((struct ieee80211_hdr *)p) |= IEEE80211_QOS_CTL_A_MSDU_PRESENT;
	skb_set_network_header(o, hl + 14 + 8);
	p += hl;
	for (x = s;;) {
		const struct ieee80211_hdr *h = (void *)x->data;
		unsigned l = x->len - hl;
		ether_addr_copy(p, h->addr3);
		ether_addr_copy(p + 6, h->addr2);
		put_unaligned_be16(l, p + 12);
		memcpy(p + 14, x->data + hl, l);
		p += 14 + l;
		if (x != s)
			q->bytes -= x->len;
		kfree_skb(x);
		if (!k--)
			break;
		while ((p - o->data - hl) & 3)
			*p++ = 0;
		x = __skb_dequeue(&q->q);
	}
	w->tx_amsdu++;
	return o;
}

/* with w->l: a frame that has left the queue has its number, so that ba.c, which stops the queue
 * and reads the next number, names the right one to the access point */
static void number(struct wlan *w, struct wtxq *q, struct sk_buff *s)
{
	struct ieee80211_hdr *hd = (void *)s->data;
	if (ieee80211_is_data_qos(hd->frame_control)) {
		hd->seq_ctrl = cpu_to_le16(q->seq << 4);
		q->seq = (q->seq + 1) & 0xfff;
	} else {
		hd->seq_ctrl = cpu_to_le16(w->seq << 4);
		w->seq = (w->seq + 1) & 0xfff;
	}
}

struct sk_buff *ieee80211_tx_dequeue(struct ieee80211_hw *h, struct ieee80211_txq *t)
{
	struct wlan *w = hw_to_wlan(h);
	struct wtxq *q = txq_wtxq(t);
	struct sk_buff *s;
	struct wkey *k;
	bool room = false;
	for (;;) {
		spin_lock(&w->l);
		s = w->stopped || w->hush || q->hold || (w->rekey && q->t.tid != 7)
			    ? NULL
			    : __skb_dequeue(&q->q);
		if (s) {
			q->bytes -= s->len;
			s = merge(w, q, s);
			number(w, q, s);
		}
		if (w->full && q->q.qlen < WTXQ_MAX / 2) {
			w->full = false;
			room = true;
		}
		k = w->ptk;
		spin_unlock(&w->l);
		if (!s)
			break;
		struct ieee80211_hdr *hd = (void *)s->data;
		struct ieee80211_tx_info *i = IEEE80211_SKB_CB(s);
		if (w->secure && !(s->mark & TXM_PLAIN)) {
			if (!k) {
				w->tx_dropped++;
				kfree_skb(s);
				continue;
			}
			i->control.hw_key = k->c;
			hd->frame_control |= cpu_to_le16(IEEE80211_FCTL_PROTECTED);
		} /* never in the clear by accident */
		w->tx_sent++;
		break;
	}
	if (room && w->ev.tx_room)
		w->ev.tx_room(w->ev.arg);
	return s;
}

void ieee80211_stop_queues(struct ieee80211_hw *h)
{
	struct wlan *w = hw_to_wlan(h);
	spin_lock(&w->l);
	w->stopped = true;
	spin_unlock(&w->l);
}

void tx_wake(struct wlan *w)
{
	struct ieee80211_sta *s = w->sta;
	if (s)
		for (int i = 0; i < IEEE80211_NUM_TIDS; i++)
			if (s->txq[i] && READ_ONCE(txq_wtxq(s->txq[i])->q.qlen))
				w->ops->wake_tx_queue(&w->hw, s->txq[i]);
}

void ieee80211_wake_queues(struct ieee80211_hw *h)
{
	struct wlan *w = hw_to_wlan(h);
	spin_lock(&w->l);
	w->stopped = false;
	spin_unlock(&w->l);
	tx_wake(w);
}

struct sk_buff *tx_new(struct wlan *w, unsigned n)
{
	struct sk_buff *s = alloc_skb(w->hw.extra_tx_headroom + n + 32, GFP_KERNEL);
	if (s)
		skb_reserve(s, w->hw.extra_tx_headroom);
	return s;
}

static void info(struct wlan *w, struct sk_buff *s)
{
	struct ieee80211_tx_info *i = IEEE80211_SKB_CB(s);
	memset(i, 0, sizeof(*i));
	i->control.vif = w->vif;
	i->band = w->vif->bss_conf.chanreq.oper.chan ? w->vif->bss_conf.chanreq.oper.chan->band
						     : NL80211_BAND_2GHZ;
}

void tx_mgmt(struct wlan *w, struct sk_buff *s)
{
	if (READ_ONCE(w->broken)) {
		w->tx_dropped++;
		kfree_skb(s);
		return;
	}
	struct ieee80211_tx_control c = {.sta = w->sta};
	struct ieee80211_hdr *h = (void *)s->data;
	info(w, s);
	IEEE80211_SKB_CB(s)->flags |= IEEE80211_TX_CTL_ASSIGN_SEQ;
	if (!ieee80211_is_mgmt(h->frame_control)) {
		skb_set_queue_mapping(s, IEEE80211_AC_VO);
		s->priority = 7;
	} else
		skb_set_queue_mapping(s, IEEE80211_AC_VO);
	if (ieee80211_is_mgmt(h->frame_control) && READ_ONCE(w->mfp) && w->ptk &&
	    !is_multicast_ether_addr(h->addr1) && ieee80211_is_robust_mgmt_frame(s)) {
		IEEE80211_SKB_CB(s)->control.hw_key = w->ptk->c;
		h->frame_control |= cpu_to_le16(IEEE80211_FCTL_PROTECTED);
	} /* with the wiphy lock, so the key stays */
	h->seq_ctrl = cpu_to_le16(w->seq << 4);
	w->seq = (w->seq + 1) & 0xfff;
	w->ops->tx(&w->hw, &c, s);
}

static u8 classify(const struct sk_buff *s, u16 type) /* s begins behind the ethernet header */
{
	static const u8 up[8] = {0, 1, 0, 3, 4, 5, 6, 6};
	u8 d; /* class selectors; 7 stays free for the key handshake */
	if (type == ETH_P_PAE)
		return 7;
	if (type == ETH_P_IP && s->len >= 20)
		d = s->data[1] >> 2;
	else if (type == ETH_P_IPV6 && s->len >= 40)
		d = (get_unaligned_be16(s->data) >> 6) & 63;
	else
		return 0;
	if (d == 46 || d == 44)
		return 6;
	return up[d >> 3];
}

int tx_ether(struct wlan *w, struct sk_buff *s, u32 mark)
{
	struct ethhdr eh;
	struct ieee80211_sta *sta = READ_ONCE(w->sta);
	u16 type;
	u8 tid;
	unsigned hl = w->wme ? 26 : 24, llc;
	struct ieee80211_hdr *h;
	struct wtxq *q;
	int r = -ENETDOWN;
	if (!sta || s->len < sizeof(eh) || s->len > 14 + 2304 - 8)
		goto bad;
	memcpy(&eh, s->data, sizeof(eh));
	type = ntohs(eh.h_proto);
	r = -EINVAL;
	if (!ether_addr_equal(eh.h_source, w->vif->addr))
		goto bad;
	skb_pull(s, sizeof(eh));
	llc = type >= ETH_P_802_3_MIN ? 8 : 0;
	tid = w->wme ? classify(s, type) : 0;
	if (s->len < 1)
		goto bad;
	r = -ENOMEM;
	s = skb_expand_head(s, llc + hl + w->hw.extra_tx_headroom);
	if (!s)
		return r;
	if (llc) {
		u8 *p = skb_push(s, 8);
		memcpy(p,
		       type == ETH_P_AARP || type == ETH_P_IPX ? bridge_tunnel_header
							       : rfc1042_header,
		       6);
		put_unaligned_be16(type, p + 6);
	}
	h = skb_push(s, hl);
	memset(h, 0, hl);
	h->frame_control = cpu_to_le16(IEEE80211_FTYPE_DATA |
				       (w->wme ? IEEE80211_STYPE_QOS_DATA : IEEE80211_STYPE_DATA) |
				       IEEE80211_FCTL_TODS);
	ether_addr_copy(h->addr1, w->bssid);
	ether_addr_copy(h->addr2, eh.h_source);
	ether_addr_copy(h->addr3, eh.h_dest);
	if (w->wme)
		*ieee80211_get_qos_ctl(h) = tid;
	info(w, s);
	s->priority = tid;
	s->protocol = eh.h_proto;
	s->mark = mark;
	skb_set_network_header(s, hl + llc);
	if (type == ETH_P_PAE)
		IEEE80211_SKB_CB(s)->control.flags |= IEEE80211_TX_CTRL_PORT_CTRL_PROTO;
	spin_lock(&w->l);
	q = w->sta == sta && sta->txq[tid] ? txq_wtxq(sta->txq[tid]) : NULL;
	if (q && q->q.qlen < WTXQ_MAX) {
		skb_set_queue_mapping(s, q->ac);
		__skb_queue_tail(&q->q, s);
		q->bytes += s->len;
		s = NULL;
		r = 0;
		if (q->q.qlen >= WTXQ_MAX)
			w->full = true;
	} /* full: said with the last one that fits, so that nothing is lost */ else if (q) {
		w->full = true;
		r = -ENOBUFS;
	} else
		r = -ENETDOWN;
	spin_unlock(&w->l);
	if (s)
		goto bad;
	w->ops->wake_tx_queue(&w->hw, &q->t);
	return 0;
bad:
	w->tx_dropped++;
	kfree_skb(s);
	return r;
}

int wlan_send(struct wlan *w, struct sk_buff *s)
{
	if (!READ_ONCE(w->port) || READ_ONCE(w->broken)) {
		kfree_skb(s);
		return -ENETDOWN;
	}
	return tx_ether(w, s, 0);
}

static void status(struct wlan *w, struct sk_buff *s)
{
	bool ack = IEEE80211_SKB_CB(s)->flags & IEEE80211_TX_STAT_ACK;
	if (ack) {
		w->tx_acked++;
		w->last_rx = osal_ns();
	}
	if (s->mark & TXM_PROBE && ack)
		w->probe_ok++;
	kfree_skb(s);
}

void ieee80211_tx_status_irqsafe(struct ieee80211_hw *h, struct sk_buff *s)
{
	status(hw_to_wlan(h), s);
}

void ieee80211_tx_status_skb(struct ieee80211_hw *h, struct sk_buff *s)
{
	status(hw_to_wlan(h), s);
}

void ieee80211_free_txskb(struct ieee80211_hw *h, struct sk_buff *s)
{
	if (s)
		hw_to_wlan(h)->tx_dropped++;
	kfree_skb(s);
}

/* frames that the card keeps to send by itself */
struct sk_buff *ieee80211_nullfunc_get(struct ieee80211_hw *hw, struct ieee80211_vif *v, int link,
				       bool qos)
{
	unsigned n = qos ? 26 : 24;
	struct sk_buff *s = tx_new(hw_to_wlan(hw), n);
	struct ieee80211_hdr *h;
	if (!s)
		return NULL;
	h = skb_put(s, n);
	memset(h, 0, n);
	h->frame_control =
		cpu_to_le16(IEEE80211_FTYPE_DATA |
			    (qos ? IEEE80211_STYPE_QOS_NULLFUNC : IEEE80211_STYPE_NULLFUNC) |
			    IEEE80211_FCTL_TODS);
	ether_addr_copy(h->addr1, v->bss_conf.bssid);
	ether_addr_copy(h->addr2, v->addr);
	ether_addr_copy(h->addr3, v->bss_conf.bssid);
	if (qos)
		*ieee80211_get_qos_ctl(h) = 7;
	return s;
}

struct sk_buff *ieee80211_pspoll_get(struct ieee80211_hw *hw, struct ieee80211_vif *v)
{
	struct sk_buff *s = tx_new(hw_to_wlan(hw), sizeof(struct ieee80211_pspoll));
	struct ieee80211_pspoll *p;
	if (!s)
		return NULL;
	p = skb_put(s, sizeof(*p));
	memset(p, 0, sizeof(*p));
	p->frame_control = cpu_to_le16(IEEE80211_FTYPE_CTL | IEEE80211_STYPE_PSPOLL);
	p->aid = cpu_to_le16(v->cfg.aid | 0xc000);
	ether_addr_copy(p->bssid, v->bss_conf.bssid);
	ether_addr_copy(p->ta, v->addr);
	return s;
}
