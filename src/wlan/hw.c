// SPDX-License-Identifier: GPL-2.0-only
/* Making and registering the device, and work that runs under the wiphy lock. */
#include "wlan.h"
struct wlan *wlan_the;
const unsigned char rfc1042_header[] __aligned(2) = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0x00};
const unsigned char bridge_tunnel_header[] __aligned(2) = {0xaa, 0xaa, 0x03, 0x00, 0x00, 0xf8};

static void wk_main(struct work_struct *work)
{
	struct wlan *w = container_of(work, struct wlan, wk);
	struct wiphy *wiphy = w->hw.wiphy;
	for (;;) {
		struct wiphy_work *k;
		wiphy_lock(wiphy);
		spin_lock(&w->wk_lock);
		k = list_first_entry_or_null(&w->wk_list, struct wiphy_work, entry);
		if (k)
			list_del_init(&k->entry);
		spin_unlock(&w->wk_lock);
		if (k)
			k->func(wiphy, k);
		wiphy_unlock(wiphy);
		if (!k)
			return;
	}
}

struct ieee80211_hw *ieee80211_alloc_hw_nm(size_t priv, const struct ieee80211_ops *ops,
					   const char *name)
{
	struct wiphy *wiphy = osal_alloc(sizeof(*wiphy) + sizeof(void *));
	struct wlan *w = osal_alloc(ALIGN(sizeof(*w), 64) + priv);
	if (!wiphy || !w) {
		kfree(wiphy);
		kfree(w);
		return NULL;
	}
	wiphy_wlan(wiphy) = w;
	w->ops = ops;
	w->hw.wiphy = wiphy;
	w->hw.priv = (u8 *)w + ALIGN(sizeof(*w), 64);
	mutex_init(&wiphy->mtx);
	INIT_LIST_HEAD(&w->wk_list);
	INIT_WORK(&w->wk, wk_main);
	w->hw.queues = 1;
	w->hw.max_rates = 1;
	w->hw.max_rx_aggregation_subframes = 64;
	w->hw.max_tx_aggregation_subframes = 64;
	w->hw.offchannel_tx_hw_queue = IEEE80211_INVAL_HW_QUEUE;
	sta_work_init(w);
	return &w->hw;
}

void ieee80211_free_hw(struct ieee80211_hw *hw)
{
	struct wlan *w = hw_to_wlan(hw);
	cancel_work_sync(&w->wk);
	mutex_destroy(&hw->wiphy->mtx);
	kfree(hw->wiphy);
	kfree(w);
}

struct ieee80211_hw *wiphy_to_ieee80211_hw(struct wiphy *wiphy)
{
	return &wiphy_wlan(wiphy)->hw;
}

/* What is allowed everywhere: 20 dBm; on 5 and 6 GHz and on channels 12 and 13 nothing is sent
 * before an access point was heard there. The driver's own power tables for the country in the
 * card's memory come on top of that, and its notifier switches channels off. */
static void reg_world(struct wiphy *wiphy)
{
	for (int b = 0; b < NUM_NL80211_BANDS; b++)
		for (int i = 0; wiphy->bands[b] && i < wiphy->bands[b]->n_channels; i++) {
			struct ieee80211_channel *c = &wiphy->bands[b]->channels[i];
			int f = c->center_freq;
			u32 fl = c->orig_flags;
			c->max_power = c->orig_mpwr ? min(c->orig_mpwr, 20) : 20;
			c->max_reg_power = 20;
			if (b == NL80211_BAND_2GHZ)
				fl |= f > 2472   ? IEEE80211_CHAN_DISABLED
				      : f > 2462 ? IEEE80211_CHAN_NO_IR
						 : 0;
			else
				fl |= IEEE80211_CHAN_NO_IR |
				      (f >= 5250 && f <= 5730 ? IEEE80211_CHAN_RADAR : 0);
			c->flags = fl;
		}
}

/* Linux: wiphy_update_regulatory. The driver keeps its pointer to the country's tables only from
 * this call on, so it must come during the registration */
static void reg_update(struct wlan *w)
{
	reg_world(w->hw.wiphy);
	if (w->hw.wiphy->reg_notifier)
		w->hw.wiphy->reg_notifier(w->hw.wiphy, &w->reg);
}

/* With the wiphy lock, for the start of a connection: the rules that count now are applied at once,
 * not by the worker */
void reg_now(struct wlan *w)
{
	wiphy_work_cancel(w->hw.wiphy, &w->reg_wk);
	reg_update(w);
}

static void reg_work(struct wiphy *wiphy, struct wiphy_work *k)
{
	reg_update(container_of(k, struct wlan, reg_wk));
}

/* the driver knows the country: applied later, from the worker, as in Linux */
int regulatory_hint(struct wiphy *wiphy, const char *alpha2)
{
	struct wlan *w = wiphy_wlan(wiphy);
	if (WARN_ON(!alpha2))
		return -EINVAL;
	wiphy->regulatory_flags &= ~REGULATORY_CUSTOM_REG;
	wiphy_lock(wiphy);
	w->reg.initiator = NL80211_REGDOM_SET_BY_DRIVER;
	w->reg.alpha2[0] = alpha2[0];
	w->reg.alpha2[1] = alpha2[1];
	wiphy_unlock(wiphy);
	printk_("", "country hint %c%c", alpha2[0], alpha2[1]);
	wiphy_work_queue(wiphy, &w->reg_wk);
	return 0;
}

/* With the wiphy lock. A card without a country of its own follows the access point that it is
 * connected to (a2: from its beacon; 0: no longer), as in Linux. Without a country rtw89 keeps the
 * whole 6 GHz band off. More than 20 dBm are never allowed by it. */
void reg_country(struct wlan *w, const u8 *a2)
{
	struct regulatory_request q = {.initiator = NL80211_REGDOM_SET_BY_CORE,
				       .alpha2 = "00",
				       .processed = true,
				       .country_ie_env = ENVIRON_ANY};
	if (w->hw.wiphy->regulatory_flags & REGULATORY_COUNTRY_IE_IGNORE)
		return;
	if (a2) {
		if (a2[0] < 'A' || a2[0] > 'Z' || a2[1] < 'A' || a2[1] > 'Z')
			return;
		q.initiator = NL80211_REGDOM_SET_BY_COUNTRY_IE;
		q.alpha2[0] = a2[0];
		q.alpha2[1] = a2[1];
		q.country_ie_env = a2[2] == 'I'   ? ENVIRON_INDOOR
				   : a2[2] == 'O' ? ENVIRON_OUTDOOR
						  : ENVIRON_ANY;
	}
	if (!memcmp(q.alpha2, w->reg.alpha2, 2))
		return;
	w->reg = q;
	wiphy_work_queue(w->hw.wiphy, &w->reg_wk);
}

/* Everything that Linux's ieee80211_register_hw and wiphy_register do to the driver's structures
 * and that matters for one station */
int ieee80211_register_hw(struct ieee80211_hw *hw)
{
	struct wlan *w = hw_to_wlan(hw);
	struct wiphy *wiphy = hw->wiphy;
	bool any = false;
	if (WARN_ON(!is_valid_ether_addr(wiphy->perm_addr)))
		return -EINVAL;
	for (int b = 0; b < NUM_NL80211_BANDS; b++) {
		struct ieee80211_supported_band *s = wiphy->bands[b];
		bool nss;
		if (!s)
			continue;
		if (WARN_ON(!s->n_channels || !s->n_bitrates || s->n_bitrates > 32))
			return -EINVAL;
		s->band = b;
		any = true;
		if (WARN_ON(hw->queues < IEEE80211_NUM_ACS))
			return -EINVAL;
		if (s->ht_cap.ht_supported)
			s->ht_cap.cap |=
				WLAN_HT_CAP_SM_PS_DISABLED
				<< IEEE80211_HT_CAP_SM_PS_SHIFT; /* all antennas always listen */
		nss = s->vht_cap.vht_mcs.tx_highest & cpu_to_le16(IEEE80211_VHT_EXT_NSS_BW_CAPABLE);
		if (s->vht_cap.vht_supported &&
		    nss != ieee80211_hw_check(hw, SUPPORTS_VHT_EXT_NSS_BW))
			s->vht_cap.vht_mcs.tx_highest ^=
				cpu_to_le16(IEEE80211_VHT_EXT_NSS_BW_CAPABLE);
		for (int i = 0; i < s->n_channels; i++) {
			struct ieee80211_channel *c = &s->channels[i];
			c->orig_flags = c->flags;
			c->orig_mag = INT_MAX;
			c->orig_mpwr = c->max_power;
			c->band = b;
		}
	}
	if (WARN_ON(!any))
		return -EINVAL;
	if (!hw->max_listen_interval)
		hw->max_listen_interval = 5;
	hw->conf.listen_interval = hw->max_listen_interval;
	if (!hw->max_report_rates)
		hw->max_report_rates = hw->max_rates;
	if (!hw->weight_multiplier)
		hw->weight_multiplier = 1;
	wiphy_work_init(&w->reg_wk, reg_work);
	w->reg = (struct regulatory_request){.initiator = NL80211_REGDOM_SET_BY_CORE,
					     .alpha2 = "00",
					     .processed = true,
					     .country_ie_env = ENVIRON_ANY};
	w->registered = true;
	wlan_the = w;
	reg_update(w);
	return 0;
}

void ieee80211_unregister_hw(struct ieee80211_hw *hw)
{
	struct wlan *w = hw_to_wlan(hw);
	if (!w->registered)
		return;
	wlan_down(w); /* Linux takes the interface down by itself */
	wiphy_lock(hw->wiphy);
	wiphy_work_cancel(hw->wiphy, &w->reg_wk);
	wiphy_unlock(hw->wiphy);
	w->registered = false;
	wlan_the = NULL;
	cancel_work_sync(&w->wk);
}

void wiphy_work_queue(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = wiphy_wlan(wiphy);
	spin_lock(&w->wk_lock);
	if (list_empty(&k->entry))
		list_add_tail(&k->entry, &w->wk_list);
	spin_unlock(&w->wk_lock);
	queue_work(system_wq, &w->wk);
}

void wiphy_work_cancel(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = wiphy_wlan(wiphy);
	spin_lock(&w->wk_lock);
	if (!list_empty(&k->entry))
		list_del_init(&k->entry);
	spin_unlock(&w->wk_lock);
}

/* the caller holds the wiphy lock, so nothing of this queue can be running now */
void wiphy_work_flush(struct wiphy *wiphy, struct wiphy_work *k)
{
	struct wlan *w = wiphy_wlan(wiphy);
	struct wiphy_work *x;
	bool last = false;
	while (!last) {
		spin_lock(&w->wk_lock);
		x = list_first_entry_or_null(&w->wk_list, struct wiphy_work, entry);
		if (k && list_empty(&k->entry))
			x = NULL;
		if (x)
			list_del_init(&x->entry);
		spin_unlock(&w->wk_lock);
		if (!x)
			return;
		last = x == k;
		x->func(wiphy, x);
	}
}

void wiphy_delayed_work_timer(struct timer_list *t)
{
	struct wiphy_delayed_work *d = container_of(t, struct wiphy_delayed_work, timer);
	wiphy_work_queue(d->wiphy, &d->work);
}

void wiphy_delayed_work_queue(struct wiphy *wiphy, struct wiphy_delayed_work *d,
			      unsigned long delay)
{
	d->wiphy = wiphy;
	if (!delay) {
		timer_delete(&d->timer);
		wiphy_work_queue(wiphy, &d->work);
		return;
	}
	mod_timer(&d->timer, jiffies + delay);
}

void wiphy_delayed_work_cancel(struct wiphy *wiphy, struct wiphy_delayed_work *d)
{
	timer_delete_sync(&d->timer);
	wiphy_work_cancel(wiphy, &d->work);
}

void wiphy_delayed_work_flush(struct wiphy *wiphy, struct wiphy_delayed_work *d)
{
	if (timer_delete_sync(&d->timer))
		wiphy_work_queue(wiphy, &d->work);
	wiphy_work_flush(wiphy, &d->work);
}

bool wiphy_delayed_work_pending(struct wiphy *wiphy, struct wiphy_delayed_work *d)
{
	return timer_pending(&d->timer);
}

void ieee80211_queue_work(struct ieee80211_hw *hw, struct work_struct *w)
{
	queue_work(system_wq, w);
}

void ieee80211_queue_delayed_work(struct ieee80211_hw *hw, struct delayed_work *d,
				  unsigned long delay)
{
	queue_delayed_work(system_wq, d, delay);
}

const struct element *cfg80211_find_elem_match(u8 eid, const u8 *ies, unsigned int len,
					       const u8 *match, unsigned int match_len,
					       unsigned int off)
{
	while (len >= 2 && len >= 2u + ies[1]) {
		if (ies[0] == eid && ies[1] >= off + match_len &&
		    !memcmp(ies + 2 + off, match, match_len))
			return (const void *)ies;
		len -= 2 + ies[1];
		ies += 2 + ies[1];
	}
	return NULL;
}

/* the channel a beacon says it was sent on: DS parameter, else HT operation, 6 GHz: HE operation */
int cfg80211_get_ies_channel_number(const u8 *ie, size_t len, enum nl80211_band band)
{
	const struct element *e;
	if (band == NL80211_BAND_6GHZ) {
		e = cfg80211_find_ext_elem(WLAN_EID_EXT_HE_OPERATION, ie, len);
		if (e && e->datalen >= 1 + sizeof(struct ieee80211_he_operation) &&
		    e->datalen >= ieee80211_he_oper_size(&e->data[1])) {
			const struct ieee80211_he_6ghz_oper *o =
				ieee80211_he_6ghz_oper((const void *)&e->data[1]);
			if (o)
				return o->primary;
		}
		return -1;
	}
	if ((e = cfg80211_find_elem(WLAN_EID_DS_PARAMS, ie, len)) && e->datalen == 1)
		return e->data[0];
	if ((e = cfg80211_find_elem(WLAN_EID_HT_OPERATION, ie, len)) && e->datalen >= 1)
		return e->data[0];
	return -1;
}

/* the radio switch: the driver reports it, the glue shows it */
void wiphy_rfkill_start_polling(struct wiphy *wiphy) {}

void wiphy_rfkill_set_hw_state_reason(struct wiphy *wiphy, bool blocked,
				      enum rfkill_hard_block_reasons why)
{
	struct wlan *w = wiphy_wlan(wiphy);
	printk_("", "radio switch: %s", blocked ? "off" : "on");
	w->rf_off = blocked;
}
