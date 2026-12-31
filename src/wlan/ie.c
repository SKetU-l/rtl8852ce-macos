// SPDX-License-Identifier: GPL-2.0-only
#include "ie.h"
#include <linux/ieee80211.h>

static void take(struct wel *w, const u8 *d, size_t n, size_t min, size_t max)
{
	if (!w->d && n >= min && n <= max) {
		w->d = d;
		w->n = n;
	}
} /* the first one counts */

void wlan_elems(const u8 *p, size_t n, struct wlan_elems *e)
{
	memset(e, 0, sizeof(*e));
	while (n >= 2 && n - 2 >= p[1]) {
		const u8 *d = p + 2;
		size_t l = p[1];
		switch (p[0]) {
		case WLAN_EID_SSID:
			take(&e->ssid, d, l, 0, 32);
			break;
		case WLAN_EID_SUPP_RATES:
			take(&e->rates, d, l, 1, 255);
			break;
		case WLAN_EID_EXT_SUPP_RATES:
			take(&e->xrates, d, l, 1, 255);
			break;
		case WLAN_EID_DS_PARAMS:
			take(&e->ds, d, l, 1, 1);
			break;
		case WLAN_EID_TIM:
			take(&e->tim, d, l, 4, 254);
			break;
		case WLAN_EID_COUNTRY:
			take(&e->country, d, l, 6, 255);
			break;
		case WLAN_EID_CHANNEL_SWITCH:
			take(&e->csa, d, l, 3, 3);
			break;
		case WLAN_EID_EXT_CHANSWITCH_ANN:
			take(&e->ecsa, d, l, 4, 4);
			break;
		case WLAN_EID_HT_CAPABILITY:
			take(&e->ht_cap, d, l, sizeof(struct ieee80211_ht_cap), 255);
			break;
		case WLAN_EID_HT_OPERATION:
			take(&e->ht_op, d, l, sizeof(struct ieee80211_ht_operation), 255);
			break;
		case WLAN_EID_VHT_CAPABILITY:
			take(&e->vht_cap, d, l, sizeof(struct ieee80211_vht_cap), 255);
			break;
		case WLAN_EID_VHT_OPERATION:
			take(&e->vht_op, d, l, sizeof(struct ieee80211_vht_operation), 255);
			break;
		case WLAN_EID_OPMODE_NOTIF:
			take(&e->opmode, d, l, 1, 255);
			break;
		case WLAN_EID_RSN:
			take(&e->rsn, d, l, 2, 255);
			break;
		case WLAN_EID_RSNX:
			take(&e->rsnx, d, l, 1, 255);
			break;
		case WLAN_EID_EXT_CAPABILITY:
			take(&e->ext_cap, d, l, 1, 255);
			break;
		case WLAN_EID_TIMEOUT_INTERVAL:
			take(&e->timeout, d, l, 5, 5);
			break;
		case WLAN_EID_VENDOR_SPECIFIC:
			if (l >= 4 && !memcmp(d, "\x00\x50\xf2\x01", 4))
				take(&e->wpa, d, l, 4, 255);
			if (l >= 6 && !memcmp(d, "\x00\x50\xf2\x02\x01\x01", 6))
				take(&e->wmm, d, l, 24, 255);
			break;
		case WLAN_EID_EXTENSION:
			if (!l)
				break;
			switch (d[0]) {
			case WLAN_EID_EXT_HE_CAPABILITY:
				take(&e->he_cap, d + 1, l - 1, sizeof(struct ieee80211_he_cap_elem),
				     255);
				if (e->he_cap.d &&
				    !ieee80211_he_capa_size_ok(e->he_cap.d, e->he_cap.n))
					e->he_cap.d = NULL;
				break;
			case WLAN_EID_EXT_HE_OPERATION:
				take(&e->he_op, d + 1, l - 1, sizeof(struct ieee80211_he_operation),
				     255);
				if (e->he_op.d && ieee80211_he_oper_size(e->he_op.d) > l)
					e->he_op.d = NULL; /* both with the number of the element */
				break;
			case WLAN_EID_EXT_HE_6GHZ_CAPA:
				take(&e->he_6g, d + 1, l - 1, sizeof(struct ieee80211_he_6ghz_capa),
				     255);
				break;
			case WLAN_EID_EXT_HE_SPR:
				take(&e->he_spr, d + 1, l - 1, sizeof(struct ieee80211_he_spr),
				     255);
				if (e->he_spr.d && ieee80211_he_spr_size(e->he_spr.d) > l)
					e->he_spr.d = NULL;
				break;
			case WLAN_EID_EXT_HE_MU_EDCA:
				take(&e->he_mu_edca, d + 1, l - 1,
				     sizeof(struct ieee80211_mu_edca_param_set), 255);
				break;
			case WLAN_EID_EXT_EHT_CAPABILITY:
				take(&e->eht_cap, d + 1, l - 1,
				     sizeof(struct ieee80211_eht_cap_elem_fixed), 255);
				break;
			}
		}
		p = d + l;
		n -= 2 + l;
	}
	e->whole = !n;
}

static u8 suite(const u8 *p)
{
	return !memcmp(p, "\x00\x0f\xac", 3) && p[3] < 31 ? p[3] : 31;
}

static bool
list(const u8 **p, size_t *n,
     u32 *bits) /* a counted list of suites; at the end of the element it may be missing */
{
	u32 c;
	if (*n < 2)
		return !*n;
	c = get_unaligned_le16(*p);
	*p += 2;
	*n -= 2;
	if (!c || c > *n / 4)
		return false;
	for (*bits = 0; c--; *p += 4, *n -= 4)
		*bits |= RSNBIT(suite(*p));
	return true;
}

bool rsn_parse(const u8 *d, size_t n, struct rsn_info *r)
{
	memset(r, 0, sizeof(*r));
	r->group = CIPHER_CCMP;
	r->pairwise = RSNBIT(CIPHER_CCMP);
	r->akm = RSNBIT(AKM_8021X);
	r->group_mgmt = CIPHER_BIP_CMAC; /* what the standard says when a part is left out */
	if (n < 2 || get_unaligned_le16(d) != 1)
		return false;
	d += 2;
	n -= 2;
	if (!n)
		return true;
	if (n < 4)
		return false;
	r->group = suite(d);
	d += 4;
	n -= 4;
	if (!list(&d, &n, &r->pairwise) || !list(&d, &n, &r->akm))
		return false;
	if (!n)
		return true;
	if (n < 2)
		return false;
	r->caps = get_unaligned_le16(d);
	d += 2;
	n -= 2;
	if (!n)
		return true;
	if (n < 2)
		return false;
	{
		u32 c = get_unaligned_le16(d);
		d += 2;
		n -= 2;
		if (c > n / 16)
			return false;
		d += 16 * c;
		n -= 16 * c;
	} /* PMKIDs */
	if (n >= 4)
		r->group_mgmt = suite(d);
	return !n || n >= 4;
}
