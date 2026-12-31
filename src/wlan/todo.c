// SPDX-License-Identifier: GPL-2.0-only
/* Calls of rtw89 into the 802.11 layer that are not written yet. None of them can be reached while
 * the interface is never started (first hardware step); each one says so when it is called. They
 * move to files of their own one after the other. */
#include "wlan.h"
#define TODO() shim_warn(__FILE__, __LINE__, __func__)

bool ieee80211_beacon_cntdwn_is_complete(struct ieee80211_vif *v, unsigned int l)
{
	TODO();
	return false;
}

struct sk_buff *ieee80211_beacon_get_tim(struct ieee80211_hw *h, struct ieee80211_vif *v, u16 *o,
					 u16 *l, unsigned int k)
{
	return NULL;
} /* access point only */

void ieee80211_cqm_rssi_notify(
	struct ieee80211_vif *v, enum nl80211_cqm_rssi_threshold_event e, s32 l,
	gfp_t g) /* the firmware measured that the signal went above or below a threshold; with the
		    wiphy lock. Our own list holds the signal that macOS is told */
{
	struct wlan *w = wlan_the;
	struct wbss *x;
	if (!w || w->state < WLAN_KEYS || l >= 0 || l < -127)
		return;
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l)
		if (ether_addr_equal(x->b.bssid, w->bssid))
			x->b.signal = l * 100;
	spin_unlock(&w->l);
}

void ieee80211_csa_finish(struct ieee80211_vif *v, unsigned int l)
{
	TODO();
} /* access point only; a station: sta_csa */

int ieee80211_emulate_add_chanctx(struct ieee80211_hw *h, struct ieee80211_chanctx_conf *c)
{
	TODO();
	return -EOPNOTSUPP;
}

void ieee80211_emulate_remove_chanctx(struct ieee80211_hw *h, struct ieee80211_chanctx_conf *c)
{
	TODO();
}

void ieee80211_emulate_change_chanctx(struct ieee80211_hw *h, struct ieee80211_chanctx_conf *c,
				      u32 x)
{
	TODO();
}

int ieee80211_emulate_switch_vif_chanctx(struct ieee80211_hw *h,
					 struct ieee80211_vif_chanctx_switch *v, int n,
					 enum ieee80211_chanctx_switch_mode m)
{
	TODO();
	return -EOPNOTSUPP;
}

void ieee80211_ready_on_channel(struct ieee80211_hw *h)
{
	TODO();
}

void ieee80211_remain_on_channel_expired(struct ieee80211_hw *h)
{
	TODO();
}

int ieee80211_set_active_links(struct ieee80211_vif *v, u16 l)
{
	TODO();
	return -EOPNOTSUPP;
}

int ieee80211_sta_ps_transition(struct ieee80211_sta *t, bool s)
{
	return 0;
}

void ieee80211_sta_pspoll(struct ieee80211_sta *t) {}

void ieee80211_sta_uapsd_trigger(struct ieee80211_sta *t, u8 tid) {}
