// SPDX-License-Identifier: GPL-2.0-only
/* Block acknowledgement: many frames in one go, one answer for all of them. The two sides agree on
 * it for each traffic class (ADDBA, DELBA). Sending: the card's firmware does the aggregation and
 * repetition. Receiving: the card answers, but hands the frames over as they come, so they are put
 * in order here. After Linux's net/mac80211/{agg-tx,agg-rx,rx}.c. Agreements change under the wiphy
 * lock; the frames waiting for their turn belong to the receive thread alone. */
#include "wlan.h"

enum { BA_NONE, BA_ASKED, BA_ON };

#define BA_SLOTS 256
#define SN(x) ((x) & 0xfff)

struct wba_rx {
	struct rcu_head rcu;
	u16 head, size;
	int stored;
	bool started;
	u8 token;

	struct {
		struct sk_buff *s;
		u64 t;
		const struct wkey *k;
	} q[BA_SLOTS];
};

static bool sn_less(u16 a, u16 b)
{
	return SN(a - b) > 0x800;
}

static struct sk_buff *frame(struct wlan *w, u8 what, unsigned n)
{
	struct sk_buff *s = tx_new(w, 24 + 2 + n);
	struct ieee80211_mgmt *m;
	u8 *p;
	if (!s)
		return NULL;
	m = skb_put(s, 24);
	memset(m, 0, 24);
	m->frame_control = cpu_to_le16(IEEE80211_FTYPE_MGMT | IEEE80211_STYPE_ACTION);
	ether_addr_copy(m->da, w->bssid);
	ether_addr_copy(m->sa, w->vif->addr);
	ether_addr_copy(m->bssid, w->bssid);
	p = skb_put(s, 2);
	p[0] = WLAN_CATEGORY_BACK;
	p[1] = what;
	return s;
}

static void ext(struct wlan *w, struct sk_buff *s, u8 theirs, u16 size)
{
	u8 *p;
	if (!w->sta->deflink.he_cap.has_he)
		return;
	p = skb_put(s, 3);
	p[0] = WLAN_EID_ADDBA_EXT;
	p[1] = 1;
	p[2] = IEEE80211_ADDBA_EXT_NO_FRAG;
	if (theirs)
		p[2] &= theirs;
	p[2] |= u8_encode_bits(size >> IEEE80211_ADDBA_EXT_BUF_SIZE_SHIFT,
			       IEEE80211_ADDBA_EXT_BUF_SIZE_MASK);
}

static u8 their_ext(struct wlan *w, const u8 *p, unsigned n, u16 *size)
{
	if (!w->sta->deflink.he_cap.has_he)
		return 0;
	while (n >= 2 && p[1] + 2u <= n) {
		if (p[0] == WLAN_EID_ADDBA_EXT && p[1] >= 1) {
			*size |= u8_get_bits(p[2], IEEE80211_ADDBA_EXT_BUF_SIZE_MASK)
				 << IEEE80211_ADDBA_EXT_BUF_SIZE_SHIFT;
			return p[2];
		}
		n -= p[1] + 2;
		p += p[1] + 2;
	}
	return 0;
}

static void delba(struct wlan *w, int tid, bool ours, u16 why)
{
	struct sk_buff *s = frame(w, WLAN_ACTION_DELBA, 4);
	u8 *p;
	if (!s)
		return;
	p = skb_put(s, 4);
	put_unaligned_le16((ours ? IEEE80211_DELBA_PARAM_INITIATOR_MASK : 0) | tid << 12, p);
	put_unaligned_le16(why, p + 2);
	tx_mgmt(w, s);
}

static int action(struct wlan *w, enum ieee80211_ampdu_mlme_action a, int tid, u16 ssn, u16 size,
		  bool amsdu)
{
	struct ieee80211_ampdu_params p = {.action = a,
					   .sta = w->sta,
					   .tid = tid,
					   .ssn = ssn,
					   .buf_size = size,
					   .amsdu = amsdu};
	return w->ops->ampdu_action(&w->hw, w->vif, &p);
}

/* ---- sending ---- */
static void hold(struct wlan *w, int tid, bool on)
{
	struct wtxq *q = txq_wtxq(w->sta->txq[tid]);
	spin_lock(&w->l);
	q->hold = on;
	spin_unlock(&w->l);
	if (!on && READ_ONCE(q->q.qlen))
		w->ops->wake_tx_queue(&w->hw, &q->t);
}

/* The driver asks when there is traffic; from its own thread and with a lock of its own. -EINVAL:
 * never ask again for this class */
int ieee80211_start_tx_ba_session(struct ieee80211_sta *t, u16 tid, u16 timeout)
{
	struct wlan *w = wlan_the;
	struct wba_tx *b;
	int r = 0;
	if (!w || tid > 7 ||
	    !(t->deflink.ht_cap.ht_supported || t->deflink.vht_cap.vht_supported ||
	      t->deflink.he_cap.has_he) ||
	    !t->wme)
		return -EINVAL;
	b = &w->btx[tid];
	spin_lock(&w->l);
	if (w->sta != t || !READ_ONCE(w->port) || b->st != BA_NONE || b->want)
		r = -EAGAIN;
	else if (b->tries > 15 || (b->tries > 3 && osal_ns() - b->asked < 15000000000ull))
		r = -EBUSY;
	else
		b->want = true;
	spin_unlock(&w->l);
	if (!r)
		wiphy_work_queue(w->hw.wiphy, &w->ba_wk);
	return r;
}

int ieee80211_stop_tx_ba_session(struct ieee80211_sta *t, u16 tid)
{
	struct wlan *w = wlan_the;
	if (!w || tid > 7)
		return -EINVAL;
	if (w->btx[tid].st == BA_NONE)
		return -ENOENT;
	w->btx[tid].stop = true;
	wiphy_work_queue(w->hw.wiphy, &w->ba_wk);
	return 0;
}

void ieee80211_stop_tx_ba_cb_irqsafe(struct ieee80211_vif *v, const u8 *a, u16 tid) {
} /* the driver is done at once */

static void tx_end(struct wlan *w, int tid, enum ieee80211_ampdu_mlme_action a)
{
	struct wba_tx *b = &w->btx[tid];
	if (b->st == BA_ON)
		action(w, a, tid, 0, 0, false);
	b->st = BA_NONE;
	b->stop = false;
	b->amsdu = false;
	hold(w, tid, false);
}

static void ask(struct wlan *w, int tid)
{
	struct wba_tx *b = &w->btx[tid];
	struct sk_buff *s;
	u8 *p;
	struct wtxq *q = txq_wtxq(w->sta->txq[tid]);
	u16 size = w->sta->deflink.he_cap.has_he ? min_t(u16, w->hw.max_tx_aggregation_subframes,
							 IEEE80211_MAX_AMPDU_BUF_HE)
						 : IEEE80211_MAX_AMPDU_BUF_HT;
	if (action(w, IEEE80211_AMPDU_TX_START, tid, 0, 0, false) !=
	    IEEE80211_AMPDU_TX_START_IMMEDIATE)
		return;
	hold(w, tid, true);
	synchronize_net(); /* as Linux: a frame that has left the queue, but is still on its way to
			      the card, must not arrive after the question */
	spin_lock(&w->l);
	b->ssn = q->seq;
	spin_unlock(&w->l);
	b->token = ++w->ba_token;
	b->asked = osal_ns();
	b->tries++;
	b->st = BA_ASKED; /* nothing leaves this queue until the answer is there, or for 0.25 s */
	s = frame(w, WLAN_ACTION_ADDBA_REQ, 7 + 3);
	if (s) {
		p = skb_put(s, 7);
		p[0] = b->token;
		put_unaligned_le16(IEEE80211_ADDBA_PARAM_AMSDU_MASK |
					   IEEE80211_ADDBA_PARAM_POLICY_MASK | tid << 2 | size << 6,
				   p + 1);
		put_unaligned_le16(0, p + 3);
		put_unaligned_le16(b->ssn << 4, p + 5);
		ext(w, s, 0, size);
		tx_mgmt(w, s);
	}
	wiphy_delayed_work_queue(w->hw.wiphy, &w->ba_late, msecs_to_jiffies(250));
}

static void answered(struct wlan *w, const u8 *p,
		     unsigned n) /* token, status, parameters, timeout */
{
	u16 status = get_unaligned_le16(p + 1), par = get_unaligned_le16(p + 3), size = par >> 6;
	int tid = par >> 2 & 15;
	struct wba_tx *b;
	if (tid > 7)
		return;
	b = &w->btx[tid];
	if (b->st != BA_ASKED || b->token != p[0])
		return;
	their_ext(w, p + 7, n - 7, &size);
	size = min_t(u16, size, w->hw.max_tx_aggregation_subframes);
	if (status || !size) {
		b->st = BA_NONE;
		hold(w, tid, false);
		return;
	}
	b->amsdu = par & IEEE80211_ADDBA_PARAM_AMSDU_MASK;
	b->st = BA_ON;
	b->tries = 0;
	action(w, IEEE80211_AMPDU_TX_OPERATIONAL, tid, 0, size, b->amsdu);
	hold(w, tid, false);
}

static void late(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, ba_late.work);
	bool more = false;
	if (!w->sta)
		return;
	for (int t = 0; t < 8; t++)
		if (w->btx[t].st == BA_ASKED) {
			u64 a = osal_ns() - w->btx[t].asked;
			if (a > 1000000000ull) {
				w->btx[t].st = BA_NONE;
				hold(w, t, false);
				delba(w, t, true, WLAN_REASON_QSTA_NOT_USE);
			} else {
				more = true;
				if (a > 240000000ull)
					hold(w, t, false);
			}
		}
	if (more)
		wiphy_delayed_work_queue(wiphy, &w->ba_late, msecs_to_jiffies(250));
}

/* ---- receiving: the receive thread ---- */
/* k: the pairwise key when the frame came; only compared. After new keys the numbers begin again: a
 * frame from before, with its high number, would make every later one look like a repetition */
static void out(struct wlan *w, struct wba_rx *r)
{
	struct sk_buff *s = r->q[r->head % BA_SLOTS].s;
	if (s) {
		r->q[r->head % BA_SLOTS].s = NULL;
		r->stored--;
		if (r->q[r->head % BA_SLOTS].k == READ_ONCE(w->ptk))
			rx_frame(w, s);
		else {
			w->rx_oldkey++;
			kfree_skb(s);
		}
	}
	r->head = SN(r->head + 1);
}

static void forward(struct wlan *w, struct wba_rx *r, u16 to)
{
	while (sn_less(r->head, to)) {
		if (!r->q[r->head % BA_SLOTS].s)
			w->rx_missing++;
		out(w, r);
	}
}

static void ready(struct wlan *w, struct wba_rx *r)
{
	for (;;) {
		u16 k;
		u64 age;
		while (r->q[r->head % BA_SLOTS].s)
			out(w, r);
		if (!r->stored)
			return;
		for (k = SN(r->head + 1); !r->q[k % BA_SLOTS].s; k = SN(k + 1))
			;
		age = osal_ns() - r->q[k % BA_SLOTS].t;
		if (age < 100000000ull) {
			shim_queue_rx_work(&w->ro_wk, msecs_to_jiffies(100 - age / 1000000 + 1));
			return;
		} /* the missing one may still come, repeated */
		forward(w, r, k);
	}
}

/* true: the frame is taken care of. false: its turn is now */
bool ba_order(struct wlan *w, struct sk_buff *s, int tid, u16 sn)
{
	struct wba_rx *r = READ_ONCE(w->brx[tid]);
	int i;
	if (!r)
		return false;
	if (!r->started) {
		if (sn_less(sn, r->head))
			return false;
		r->started = true;
	}
	if (sn_less(sn, r->head)) {
		w->rx_late++;
		kfree_skb(s);
		return true;
	}
	if (!sn_less(sn, SN(r->head + r->size)))
		forward(w, r, SN(sn - r->size + 1));
	i = sn % BA_SLOTS;
	if (r->q[i].s) {
		w->rx_dup++;
		kfree_skb(s);
		return true;
	}
	if (sn == r->head && !r->stored) {
		r->head = SN(sn + 1);
		return false;
	}
	r->q[i].s = s;
	r->q[i].t = osal_ns();
	r->q[i].k = READ_ONCE(w->ptk);
	r->stored++;
	w->rx_ordered++;
	ready(w, r);
	return true;
}

void ba_bar(struct wlan *w, const u8 *p,
	    unsigned n) /* "everything before this number is given up" */
{
	int tid;
	struct wba_rx *r;
	if (n < 20)
		return;
	tid = get_unaligned_le16(p + 16) >> 12;
	if (tid > 7)
		return;
	r = READ_ONCE(w->brx[tid]);
	if (!r) {
		ba_stranger(w, tid);
		return;
	}
	r->started = true;
	forward(w, r, get_unaligned_le16(p + 18) >> 4);
	ready(w, r);
}

void ba_stranger(struct wlan *w, int tid)
{
	if (__atomic_fetch_or(&w->ba_told, 1u << tid, __ATOMIC_SEQ_CST) >> tid & 1)
		return;
	__atomic_fetch_or(&w->ba_tell, 1u << tid, __ATOMIC_SEQ_CST);
	wiphy_work_queue(w->hw.wiphy, &w->ba_wk);
} /* aggregated without an agreement: said once */

static void ro_work(struct work_struct *k)
{
	struct wlan *w = container_of(k, struct wlan, ro_wk.work);
	for (int t = 0; t < 8; t++) {
		struct wba_rx *r = READ_ONCE(w->brx[t]);
		if (r && r->stored)
			ready(w, r);
	}
}

/* ---- agreements ---- */
static void rx_free(struct rcu_head *h)
{
	struct wba_rx *r = container_of(h, struct wba_rx, rcu);
	for (int i = 0; i < BA_SLOTS; i++)
		kfree_skb(r->q[i].s);
	kfree(r);
}

static void rx_end(struct wlan *w, int tid)
{
	struct wba_rx *r = w->brx[tid];
	if (!r)
		return;
	WRITE_ONCE(w->brx[tid], NULL);
	action(w, IEEE80211_AMPDU_RX_STOP, tid, 0, 0, false);
	call_rcu(&r->rcu, rx_free);
} /* freed a second later: the receive thread has let go of it by then */

static void asked(struct wlan *w, const u8 *p,
		  unsigned n) /* token, parameters, timeout, first number */
{
	u16 par = get_unaligned_le16(p + 1), to = get_unaligned_le16(p + 3),
	    ssn = get_unaligned_le16(p + 5) >> 4, size = par >> 6,
	    most = w->sta->deflink.he_cap.has_he ? IEEE80211_MAX_AMPDU_BUF_HE
						 : IEEE80211_MAX_AMPDU_BUF_HT,
	    st = WLAN_STATUS_REQUEST_DECLINED;
	int tid = par >> 2 & 15;
	struct wba_rx *r;
	struct sk_buff *s;
	u8 *q, x = their_ext(w, p + 7, n - 7, &size);
	if (tid > 7 || !w->port ||
	    !(w->sta->deflink.ht_cap.ht_supported || w->sta->deflink.he_cap.has_he))
		goto say;
	if (!(par & IEEE80211_ADDBA_PARAM_POLICY_MASK) || size > most) {
		st = WLAN_STATUS_INVALID_QOS_PARAM;
		goto say;
	}
	if (!size)
		size = most;
	size = min_t(u16, size, w->hw.max_rx_aggregation_subframes);
	r = w->brx[tid];
	if (r && r->token == p[0] && r->size == size) {
		st = 0;
		goto say;
	}
	rx_end(w, tid);
	r = osal_alloc(sizeof(*r));
	if (!r)
		goto say;
	r->head = ssn;
	r->size = size;
	r->token = p[0];
	if (action(w, IEEE80211_AMPDU_RX_START, tid, ssn, size, false)) {
		kfree(r);
		goto say;
	}
	mb();
	WRITE_ONCE(w->brx[tid], r);
	__atomic_fetch_and(&w->ba_told, ~(1u << tid), __ATOMIC_SEQ_CST);
	st = 0;
say:
	s = frame(w, WLAN_ACTION_ADDBA_RESP, 7 + 3);
	if (!s)
		return;
	q = skb_put(s, 7);
	q[0] = p[0];
	put_unaligned_le16(st, q + 1);
	put_unaligned_le16(IEEE80211_ADDBA_PARAM_AMSDU_MASK | IEEE80211_ADDBA_PARAM_POLICY_MASK |
				   tid << 2 | size << 6,
			   q + 3);
	put_unaligned_le16(to, q + 5);
	ext(w, s, x, size);
	tx_mgmt(w, s);
}

void ba_action(struct wlan *w, const u8 *p,
	       unsigned n) /* from the category on; from our access point */
{
	if (!w->sta || w->state < WLAN_KEYS || n < 2 || p[0] != WLAN_CATEGORY_BACK)
		return;
	if (p[1] == WLAN_ACTION_ADDBA_REQ && n >= 9)
		asked(w, p + 2, n - 2);
	else if (p[1] == WLAN_ACTION_ADDBA_RESP && n >= 9)
		answered(w, p + 2, n - 2);
	else if (p[1] == WLAN_ACTION_DELBA && n >= 6) {
		u16 par = get_unaligned_le16(p + 2);
		int tid = par >> 12;
		if (tid > 7)
			return;
		if (par & IEEE80211_DELBA_PARAM_INITIATOR_MASK)
			rx_end(w, tid);
		else if (w->btx[tid].st != BA_NONE)
			tx_end(w, tid, IEEE80211_AMPDU_TX_STOP_CONT);
	}
}

static void work(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = container_of(k, struct wlan, ba_wk);
	u32 tell = __atomic_exchange_n(&w->ba_tell, 0, __ATOMIC_SEQ_CST);
	if (!w->sta || w->state < WLAN_KEYS)
		return;
	for (int t = 0; t < 8; t++) {
		struct wba_tx *b = &w->btx[t];
		if (b->stop && b->st != BA_NONE) {
			tx_end(w, t, IEEE80211_AMPDU_TX_STOP_CONT);
			delba(w, t, true, WLAN_REASON_QSTA_LEAVE_QBSS);
		}
		b->stop = false;
		if (b->want) {
			b->want = false;
			if (w->port && b->st == BA_NONE)
				ask(w, t);
		}
		if (tell >> t & 1 && !w->brx[t])
			delba(w, t, false, WLAN_REASON_QSTA_REQUIRE_SETUP);
	}
}

void ba_down(struct wlan *w) /* before the station goes */
{
	wiphy_work_cancel(w->hw.wiphy, &w->ba_wk);
	wiphy_delayed_work_cancel(w->hw.wiphy, &w->ba_late);
	for (int t = 0; t < 8; t++) {
		rx_end(w, t);
		if (w->btx[t].st != BA_NONE)
			tx_end(w, t, IEEE80211_AMPDU_TX_STOP_FLUSH);
	}
	memset(w->btx, 0, sizeof(w->btx));
	w->ba_told = w->ba_tell = 0;
}

void ba_init(struct wlan *w)
{
	wiphy_work_init(&w->ba_wk, work);
	wiphy_delayed_work_init(&w->ba_late, late);
	INIT_DELAYED_WORK(&w->ro_wk, ro_work);
}
