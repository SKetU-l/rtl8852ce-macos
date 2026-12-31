// SPDX-License-Identifier: GPL-2.0-only
/* Networks that are told of in the beacons of others: several networks of one access point in one
 * beacon (Multiple BSSID, usual on 6 GHz), and networks on 6 GHz named by the access points of the
 * other bands (Reduced Neighbor Report). After Linux's net/wireless/scan.c (GPL-2.0):
 * cfg80211_parse_mbssid_data, cfg80211_merge_profile, cfg80211_gen_new_ie,
 * cfg80211_is_element_inherited; cfg80211_iter_rnr, cfg80211_parse_colocated_ap,
 * cfg80211_scan_6ghz. Copyright 2008 Johannes Berg <johannes@sipsolutions.net>, 2013-2014 Intel
 * Mobile Communications GmbH, 2016 Intel Deutschland GmbH, 2018-2025 Intel Corporation */
#include "wlan.h"
#define IES_MAX 2304

static bool in(const u8 *list, u8 n, u8 id)
{
	while (n--)
		if (*list++ == id)
			return true;
	return false;
}

/* does the smaller network take this element of the big one over? */
static bool inherited(const struct element *e, const struct element *non)
{
	u8 n, m;
	if (e->id == WLAN_EID_MULTIPLE_BSSID || (e->id == WLAN_EID_EXTENSION && e->datalen > 1 &&
						 e->data[0] == WLAN_EID_EXT_EHT_MULTI_LINK))
		return false;
	if (!non || non->datalen < 2)
		return true;
	n = non->data[1];
	if (non->datalen < 3 + n)
		return true;
	m = non->data[2 + n];
	if (non->datalen < 3 + n + m)
		return true;
	return e->id == WLAN_EID_EXTENSION ? !e->datalen || !in(&non->data[3 + n], m, e->data[0])
					   : !in(&non->data[2], n, e->id);
}

static bool put(u8 **p, const u8 *end, const struct element *e)
{
	if (e->datalen + 2 > end - *p)
		return false;
	memcpy(*p, e, e->datalen + 2);
	*p += e->datalen + 2;
	return true;
}

static const struct element *same(const struct element *e, const u8 *ie, size_t n)
{
	return cfg80211_find_elem_match(e->id, ie, n, e->data, e->id == WLAN_EID_EXTENSION, 0);
}

/* the elements as the smaller network would send them in a beacon of its own; 0: no room. Elements
 * in pieces (longer than 255) are not needed by us and left out */
static size_t own_ies(const u8 *ie, size_t n, const u8 *sub, size_t sn, u8 *o)
{
	const struct element *non = cfg80211_find_ext_elem(WLAN_EID_EXT_NON_INHERITANCE, sub, sn),
			     *e, *s;
	u8 *p = o;
	const u8 *end = o + IES_MAX;
	for_each_element (e, ie, n) {
		if (e->id == WLAN_EID_FRAGMENT || (e->id == WLAN_EID_EXTENSION && !e->datalen))
			continue;
		s = same(e, sub, sn);
		if (!s && inherited(e, non)) {
			if (!put(&p, end, e))
				return 0;
			continue;
		}
		if (same(e, ie, (const u8 *)e - ie))
			continue;
		while (s) {
			if (!put(&p, end, s))
				return 0;
			s = same(e, s->data + s->datalen, sub + sn - (s->data + s->datalen));
		}
	}
	for_each_element (e, sub, sn) {
		if (e->id == WLAN_EID_NON_TX_BSSID_CAP || e->id == WLAN_EID_FRAGMENT ||
		    (e->id == WLAN_EID_EXTENSION &&
		     (!e->datalen || e->data[0] == WLAN_EID_EXT_NON_INHERITANCE)) ||
		    same(e, ie, n))
			continue;
		if (!put(&p, end, e))
			return 0;
	}
	return p - o;
}

/* a profile may go on in the next element of this kind */
static size_t profile(const u8 *ie, size_t n, const struct element *m, const struct element *s,
		      u8 *o, size_t room)
{
	size_t k = s->datalen;
	if (k > room)
		return 0;
	memcpy(o, s->data, k);
	for (;;) {
		const u8 *end = m->data + m->datalen;
		const struct element *next;
		if (s->data + s->datalen < end - 1 ||
		    !(next = cfg80211_find_elem(WLAN_EID_MULTIPLE_BSSID, end, n - (end - ie))) ||
		    next->datalen < 4)
			return k;
		s = (const void *)&next->data[1];
		if (next->data + next->datalen < s->data + s->datalen || s->id || s->datalen < 2 ||
		    s->data[0] == WLAN_EID_NON_TX_BSSID_CAP || k + s->datalen > room)
			return k;
		memcpy(o + k, s->data, s->datalen);
		k += s->datalen;
		m = next;
	}
}

void multi_bssid(struct wlan *w,
		 const struct wheard *h) /* from the receive thread; h: the beacon as it came */
{
	const struct element *m, *s;
	u8 *ies, *prof;
	if (!cfg80211_find_elem(WLAN_EID_MULTIPLE_BSSID, h->ie, h->n))
		return;
	ies = osal_alloc(IES_MAX);
	prof = osal_alloc(h->n);
	if (!ies || !prof)
		goto out;
	for_each_element_id (m, WLAN_EID_MULTIPLE_BSSID, h->ie, h->n) {
		if (m->datalen < 4 || m->data[0] < 1 || m->data[0] > 8)
			continue;
		for_each_element (s, m->data + 1, m->datalen - 1) {
			struct wheard x = *h;
			u8 a[6];
			const struct element *ix;
			size_t n;
			if (s->id || s->datalen < 4 || s->data[0] != WLAN_EID_NON_TX_BSSID_CAP ||
			    s->data[1] != 2)
				continue;
			n = profile(h->ie, h->n, m, s, prof, h->n);
			ix = cfg80211_find_elem(WLAN_EID_MULTI_BSSID_IDX, prof, n);
			if (!ix || !ix->datalen || !ix->data[0] || ix->data[0] > 46 ||
			    ix->data[0] >= 1 << m->data[0])
				continue;
			cfg80211_gen_new_bssid(h->bssid, m->data[0], ix->data[0], a);
			x.bssid = a;
			x.from = h->bssid;
			x.index = ix->data[0];
			x.most = m->data[0];
			x.cap = get_unaligned_le16(prof + 2);
			x.ie = ies;
			x.n = own_ies(h->ie, h->n, prof, n, ies);
			if (x.n)
				scan_note(w, &x);
		}
	}
out:
	kfree(ies);
	kfree(prof);
}

/* ---- the networks on 6 GHz that the others told of ---- */
int rnr_collect(struct wlan *w, const struct cfg80211_ssid *ssids, int nssids, struct wsix *o,
		int most)
{
	struct wbss *x;
	int k = 0;
	spin_lock(&w->l);
	list_for_each_entry (x, &w->bss, l) {
		const struct element *e;
		u32 own = x->ssid_len ? ~crc32_le(~0, x->ssid, x->ssid_len) : 0;
		if (!x->ies || x->from_other)
			continue;
		for_each_element_id (e, WLAN_EID_REDUCED_NEIGHBOR_REPORT, x->ies->data, x->ies->len)
			for (const u8 *p = e->data, *end = p + e->datalen;
			     end - p >= (int)sizeof(struct ieee80211_neighbor_ap_info);) {
				const struct ieee80211_neighbor_ap_info *i = (const void *)p;
				int count = u8_get_bits(i->tbtt_info_hdr,
							IEEE80211_AP_INFO_TBTT_HDR_COUNT) +
					    1,
				    len = i->tbtt_info_len, f;
				p += sizeof(*i);
				if (count * len > end - p)
					break;
				f = ieee80211_channel_to_frequency(i->channel, NL80211_BAND_6GHZ);
				if (u8_get_bits(i->tbtt_info_hdr,
						IEEE80211_AP_INFO_TBTT_HDR_TYPE) !=
					    IEEE80211_TBTT_INFO_TYPE_TBTT ||
				    i->op_class < 131 || i->op_class > 136 ||
				    !(len == 8 || len == 9 || len >= 12) || !f) {
					p += count * len;
					continue;
				}
				for (; count--; p += len) {
					const u8 *a = p + 1;
					u8 par = len >= 12 ? p[11] : p[7];
					bool has = len >= 12, want = false;
					u32 name = has ? get_unaligned_le32(p + 7) : 0;
					int q;
					if (len >= 16 &&
					    get_unaligned_le16(p + 14) &
						    IEEE80211_RNR_MLD_PARAMS_DISABLED_LINK)
						continue;
					if (!is_valid_ether_addr(a) ||
					    !(par & IEEE80211_RNR_TBTT_PARAMS_COLOC_AP))
						continue;
					if (par & IEEE80211_RNR_TBTT_PARAMS_SAME_SSID && own) {
						name = own;
						has = true;
					}
					for (q = 0; q < nssids; q++)
						want |= !ssids[q].ssid_len
								? !(par &
								    IEEE80211_RNR_TBTT_PARAMS_MULTI_BSSID) ||
									  par & IEEE80211_RNR_TBTT_PARAMS_TRANSMITTED_BSSID
								: has && name == ~crc32_le(
											 ~0,
											 ssids[q].ssid,
											 ssids[q].ssid_len);
					if (!nssids)
						want = !(par &
							 IEEE80211_RNR_TBTT_PARAMS_MULTI_BSSID) ||
						       par & IEEE80211_RNR_TBTT_PARAMS_TRANSMITTED_BSSID;
					for (q = 0; q < k && !(ether_addr_equal(o[q].bssid, a) &&
							       o[q].freq == f);
					     q++) {
					}
					if (!want || q < k || k >= most)
						continue;
					ether_addr_copy(o[k].bssid, a);
					o[k].freq = f;
					o[k].name = name;
					o[k].has_name = has;
					o[k++].active =
						par & IEEE80211_RNR_TBTT_PARAMS_PROBE_ACTIVE;
				}
			}
	}
	spin_unlock(&w->l);
	return k;
}
