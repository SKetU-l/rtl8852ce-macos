// SPDX-License-Identifier: GPL-2.0-only
/* What we can do, written into elements; what the access point can do, read from its elements; and
 * the channel both can use. After Linux's net/mac80211/{ht,vht,he,util}.c (GPL-2.0). */
#include "wlan.h"

static const struct ieee80211_sband_iftype_data *ift(const struct ieee80211_supported_band *sb)
{
	for (int i = 0; i < sb->n_iftype_data; i++)
		if (sb->iftype_data[i].types_mask & BIT(NL80211_IFTYPE_STATION))
			return &sb->iftype_data[i];
	return NULL;
}

size_t caps_rates(struct ieee80211_supported_band *sb, u8 *p)
{
	int n = min(sb->n_bitrates, 32), a = min(n, 8);
	u8 *q = p;
	*q++ = WLAN_EID_SUPP_RATES;
	*q++ = a;
	for (int i = 0; i < a; i++)
		*q++ = sb->bitrates[i].bitrate / 5;
	if (n > a) {
		*q++ = WLAN_EID_EXT_SUPP_RATES;
		*q++ = n - a;
		for (int i = a; i < n; i++)
			*q++ = sb->bitrates[i].bitrate / 5;
	}
	return q - p;
}

size_t caps_ht(struct ieee80211_supported_band *sb, u8 *p)
{
	const struct ieee80211_sta_ht_cap *c = &sb->ht_cap;
	struct ieee80211_ht_cap h = {};
	if (!c->ht_supported)
		return 0;
	h.cap_info = cpu_to_le16(c->cap);
	h.ampdu_params_info = c->ampdu_factor | c->ampdu_density
							<< IEEE80211_HT_AMPDU_PARM_DENSITY_SHIFT;
	h.mcs = c->mcs;
	p[0] = WLAN_EID_HT_CAPABILITY;
	p[1] = sizeof(h);
	memcpy(p + 2, &h, sizeof(h));
	return 2 + sizeof(h);
}

size_t caps_vht(struct ieee80211_supported_band *sb, u8 *p)
{
	struct ieee80211_vht_cap v = {};
	if (!sb->vht_cap.vht_supported)
		return 0;
	v.vht_cap_info = cpu_to_le32(sb->vht_cap.cap);
	v.supp_mcs = sb->vht_cap.vht_mcs;
	p[0] = WLAN_EID_VHT_CAPABILITY;
	p[1] = sizeof(v);
	memcpy(p + 2, &v, sizeof(v));
	return 2 + sizeof(v);
}

/* width in MHz: what the connection uses; 160 in a probe request (Linux:
 * ieee80211_get_adjusted_he_cap, ieee80211_put_he_cap, ieee80211_put_he_6ghz_cap) */
size_t caps_he(struct ieee80211_supported_band *sb, u8 *p, int width)
{
	const struct ieee80211_sband_iftype_data *d = ift(sb);
	u8 *q = p, *len;
	u8 n, m, most, ru;
	struct ieee80211_he_cap_elem c;
	if (!d || !d->he_cap.has_he)
		return 0;
	c = d->he_cap.he_cap_elem;
	most = width <= 20   ? IEEE80211_HE_PHY_CAP8_DCM_MAX_RU_242
	       : width == 40 ? IEEE80211_HE_PHY_CAP8_DCM_MAX_RU_484
	       : width == 80 ? IEEE80211_HE_PHY_CAP8_DCM_MAX_RU_996
			     : IEEE80211_HE_PHY_CAP8_DCM_MAX_RU_2x996;
	ru = c.phy_cap_info[8] & IEEE80211_HE_PHY_CAP8_DCM_MAX_RU_MASK;
	c.phy_cap_info[8] =
		(c.phy_cap_info[8] & ~IEEE80211_HE_PHY_CAP8_DCM_MAX_RU_MASK) | min(ru, most);
	if (width < 40) {
		c.phy_cap_info[0] &= ~(IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G |
				       IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_IN_2G);
		c.phy_cap_info[9] &= ~IEEE80211_HE_PHY_CAP9_LONGER_THAN_16_SIGB_OFDM_SYM;
	}
	if (width < 160) {
		c.phy_cap_info[0] &= ~(IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G |
				       IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_80PLUS80_MHZ_IN_5G);
		c.phy_cap_info[5] &= ~IEEE80211_HE_PHY_CAP5_BEAMFORMEE_NUM_SND_DIM_ABOVE_80MHZ_MASK;
		c.phy_cap_info[7] &= ~(IEEE80211_HE_PHY_CAP7_STBC_TX_ABOVE_80MHZ |
				       IEEE80211_HE_PHY_CAP7_STBC_RX_ABOVE_80MHZ);
	}
	n = ieee80211_he_mcs_nss_size(&c);
	m = ieee80211_he_ppe_size(d->he_cap.ppe_thres[0], d->he_cap.he_cap_elem.phy_cap_info);
	if (n > sizeof(d->he_cap.he_mcs_nss_supp) || m > sizeof(d->he_cap.ppe_thres))
		return 0;
	*q++ = WLAN_EID_EXTENSION;
	len = q++;
	*q++ = WLAN_EID_EXT_HE_CAPABILITY;
	memcpy(q, &c, sizeof(c));
	q += sizeof(c);
	memcpy(q, &d->he_cap.he_mcs_nss_supp, n);
	q += n;
	memcpy(q, d->he_cap.ppe_thres, m);
	q += m;
	*len = q - len - 1;
	if (sb->band == NL80211_BAND_6GHZ && d->he_6ghz_capa.capa) {
		__le16 x = d->he_6ghz_capa.capa;
		x &= cpu_to_le16(~IEEE80211_HE_6GHZ_CAP_SM_PS);
		x |= le16_encode_bits(WLAN_HT_CAP_SM_PS_DISABLED, IEEE80211_HE_6GHZ_CAP_SM_PS);
		*q++ = WLAN_EID_EXTENSION;
		*q++ = 1 + sizeof(x);
		*q++ = WLAN_EID_EXT_HE_6GHZ_CAPA;
		memcpy(q, &x, sizeof(x));
		q += sizeof(x);
	}
	return q - p;
}

int wlan_no_he;

/* May we be a Wi-Fi 6 station there? What the access point says must make sense, and we must be
 * able to do what it asks of everybody (ieee80211_verify_peer_he_mcs_support,
 * ieee80211_verify_sta_he_mcs_support). On 5 GHz not without ac, as in Linux */
bool caps_he_ok(const struct wlan_elems *e, struct ieee80211_supported_band *sb)
{
	const struct ieee80211_sband_iftype_data *own = ift(sb);
	const struct ieee80211_he_mcs_nss_supp *s;
	const struct ieee80211_he_operation *o;
	u16 tx, rx, need;
	bool ok = false;
	if (wlan_no_he || !own || !own->he_cap.has_he || !e->he_cap.d || !e->he_op.d)
		return false;
	if (sb->band == NL80211_BAND_6GHZ ? !e->he_6g.d : !e->ht_cap.d || !e->ht_op.d)
		return false;
	o = (const void *)e->he_op.d;
	if (sb->band == NL80211_BAND_5GHZ &&
	    (!e->vht_cap.d ||
	     !(e->vht_op.d ||
	       o->he_oper_params & cpu_to_le32(IEEE80211_HE_OPERATION_VHT_OPER_INFO))))
		return false;
	s = (const void *)(e->he_cap.d + sizeof(struct ieee80211_he_cap_elem));
	tx = le16_to_cpu(s->tx_mcs_80);
	rx = le16_to_cpu(s->rx_mcs_80);
	if ((tx & 3) == 3 || (rx & 3) == 3)
		return false;
	need = le16_to_cpu(o->he_mcs_nss_set);
	if (!need)
		return true; /* nonsense that some send */
	for (int i = 0; i < 16; i += 2) {
		u8 n = need >> i & 3, a = rx >> i & 3, b = tx >> i & 3;
		if (n != 3 && (a == 3 || b == 3 || a < n || b < n))
			return false;
	}
	for (int k = 0; k < 2 && !ok; k++) {
		u16 a = le16_to_cpu(k ? own->he_cap.he_mcs_nss_supp.rx_mcs_160
				      : own->he_cap.he_mcs_nss_supp.rx_mcs_80),
		    b = le16_to_cpu(k ? own->he_cap.he_mcs_nss_supp.tx_mcs_160
				      : own->he_cap.he_mcs_nss_supp.tx_mcs_80);
		ok = true;
		for (int i = 0; i < 16; i += 2) {
			u8 n = need >> i & 3;
			if (n != 3 && ((a >> i & 3) == 3 || (b >> i & 3) == 3 || (a >> i & 3) < n ||
				       (b >> i & 3) < n))
				ok = false;
		}
	}
	return ok;
}

size_t caps_ext(struct ieee80211_supported_band *sb, u8 *p, bool he)
{
	static const u8 e[10] = {WLAN_EID_EXT_CAPABILITY, 8};
	if (!sb->vht_cap.vht_supported && !he)
		return 0;
	memcpy(p, e, 10);
	if (he)
		p[2 + 2] = WLAN_EXT_CAPA3_MULTI_BSSID_SUPPORT;
	if (sb->vht_cap.vht_supported)
		p[2 + 7] = WLAN_EXT_CAPA8_OPMODE_NOTIF;
	return 10;
}

u32 caps_peer_rates(const struct wlan_elems *e, struct ieee80211_supported_band *sb, u32 *basic)
{
	u32 r = 0;
	*basic = 0;
	for (int k = 0; k < 2; k++) {
		const struct wel *l = k ? &e->xrates : &e->rates;
		for (int i = 0; l->d && i < l->n; i++)
			for (int j = 0; j < sb->n_bitrates; j++)
				if (DIV_ROUND_UP(sb->bitrates[j].bitrate, 5) == (l->d[i] & 0x7f)) {
					r |= BIT(j);
					if (l->d[i] & 0x80)
						*basic |= BIT(j);
				}
	}
	if (!r)
		r = sb->band == NL80211_BAND_2GHZ
			    ? 0xf
			    : 0x15; /* nothing we know: the lowest rates every device has */
	return r;
}

/* ---- channel ---- */
static u32 centre(const struct ieee80211_channel *c,
		  int bw) /* the middle of the block of this width in which the channel lies; 0:
			     there is none */
{
	int f = c->center_freq, base;
	if (c->band == NL80211_BAND_6GHZ)
		base = 5945;
	else if (f < 5170)
		return 0;
	else
		base = f < 5490 ? 5170 : f < 5735 ? 5490 : 5735;
	if (f < base)
		return 0;
	return base + (f - 10 - base) / bw * bw + bw / 2;
}

static bool allowed(struct wiphy *wiphy, u32 mid, int bw)
{
	for (int f = mid - bw / 2 + 10; f < (int)mid + bw / 2; f += 20) {
		struct ieee80211_channel *c = ieee80211_get_channel(wiphy, f);
		if (!c || c->flags & IEEE80211_CHAN_DISABLED ||
		    (bw == 80 && c->flags & IEEE80211_CHAN_NO_80MHZ) ||
		    (bw == 160 && c->flags & IEEE80211_CHAN_NO_160MHZ))
			return false;
	}
	return true;
}

void caps_chandef(struct wlan *w, const struct wlan_elems *e, struct ieee80211_channel *ch,
		  struct cfg80211_chan_def *d)
{
	struct ieee80211_supported_band *sb = w->hw.wiphy->bands[ch->band];
	const struct ieee80211_sband_iftype_data *own = ift(sb);
	int bw = 0;
	u32 mid = 0;
	memset(d, 0, sizeof(*d));
	d->chan = ch;
	d->center_freq1 = ch->center_freq;
	d->width = NL80211_CHAN_WIDTH_20_NOHT;
	if (ch->band == NL80211_BAND_6GHZ) {
		const struct ieee80211_he_6ghz_oper *o =
			e->he_op.d ? ieee80211_he_6ghz_oper((const void *)e->he_op.d) : NULL;
		if (!w->he)
			return;
		d->width = NL80211_CHAN_WIDTH_20;
		if (!o || o->primary != ieee80211_frequency_to_channel(ch->center_freq))
			return;
		bw = 20 << u8_get_bits(o->control, IEEE80211_HE_6GHZ_OPER_CTRL_CHANWIDTH);
		if (bw == 160 && abs(o->ccfs1 - o->ccfs0) != 8)
			bw = 80;
		if (bw == 160 && !(own->he_cap.he_cap_elem.phy_cap_info[0] &
				   IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G))
			bw = 80;
	} else {
		const struct ieee80211_ht_operation *h = (const void *)e->ht_op.d;
		const struct ieee80211_vht_operation *v = (const void *)e->vht_op.d;
		if (!sb->ht_cap.ht_supported || !e->ht_cap.d || !h)
			return;
		d->width = NL80211_CHAN_WIDTH_20;
		int sec = h->ht_param & IEEE80211_HT_PARAM_CHA_SEC_OFFSET;
		if (!(sb->ht_cap.cap & IEEE80211_HT_CAP_SUP_WIDTH_20_40) ||
		    (sec != IEEE80211_HT_PARAM_CHA_SEC_ABOVE &&
		     sec != IEEE80211_HT_PARAM_CHA_SEC_BELOW))
			return;
		if (h->primary_chan != ieee80211_frequency_to_channel(ch->center_freq))
			return;
		if (ch->band ==
		    NL80211_BAND_2GHZ) { /* 40 MHz: the block is where the access point says */
			mid = ch->center_freq +
			      (sec == IEEE80211_HT_PARAM_CHA_SEC_ABOVE ? 10 : -10);
			struct ieee80211_channel *o =
				ieee80211_get_channel(w->hw.wiphy, 2 * mid - ch->center_freq);
			if (o && !(o->flags & IEEE80211_CHAN_DISABLED) &&
			    !(ch->flags & (sec == IEEE80211_HT_PARAM_CHA_SEC_ABOVE
						   ? IEEE80211_CHAN_NO_HT40PLUS
						   : IEEE80211_CHAN_NO_HT40MINUS))) {
				d->width = NL80211_CHAN_WIDTH_40;
				d->center_freq1 = mid;
			}
			return;
		}
		bw = 40;
		mid = ch->center_freq + (sec == IEEE80211_HT_PARAM_CHA_SEC_ABOVE ? 10 : -10);
		if (centre(ch, 40) != mid)
			return;
		struct ieee80211_vht_operation hv = {};
		if (w->he && ((const struct ieee80211_he_operation *)e->he_op.d)->he_oper_params &
				     cpu_to_le32(IEEE80211_HE_OPERATION_VHT_OPER_INFO)) {
			memcpy(&hv, ((const struct ieee80211_he_operation *)e->he_op.d)->optional,
			       3);
			v = &hv;
		} /* what Wi-Fi 6 says about the channel counts for its stations */
		if (e->vht_cap.d && v && sb->vht_cap.vht_supported &&
		    v->chan_width != IEEE80211_VHT_CHANWIDTH_USE_HT) {
			u32 ac = le32_to_cpu(
				((const struct ieee80211_vht_cap *)e->vht_cap.d)->vht_cap_info);
			int s0 = v->center_freq_seg0_idx, s1 = v->center_freq_seg1_idx;
			if (!s1 && ac & IEEE80211_VHT_CAP_EXT_NSS_BW_MASK)
				s1 = (le16_to_cpu(h->operation_mode) &
				      IEEE80211_HT_OP_MODE_CCFS2_MASK) >>
				     IEEE80211_HT_OP_MODE_CCFS2_SHIFT;
			bw = v->chan_width == IEEE80211_VHT_CHANWIDTH_160MHZ ||
					     (v->chan_width == IEEE80211_VHT_CHANWIDTH_80MHZ &&
					      s1 && abs(s1 - s0) == 8)
				     ? 160
				     : 80;
			if (bw == 160 &&
			    !(sb->vht_cap.cap & (IEEE80211_VHT_CAP_SUPP_CHAN_WIDTH_MASK |
						 IEEE80211_VHT_CAP_EXT_NSS_BW_MASK)))
				bw = 80;
		}
	}
	for (; bw > 20; bw /= 2) {
		mid = centre(ch, bw);
		if (mid && allowed(w->hw.wiphy, mid, bw)) {
			d->width = bw == 160  ? NL80211_CHAN_WIDTH_160
				   : bw == 80 ? NL80211_CHAN_WIDTH_80
					      : NL80211_CHAN_WIDTH_40;
			d->center_freq1 = mid;
			return;
		}
	}
}

/* ---- the access point's abilities, cut down to ours ---- */
static u16 both(u16 peer, u16 own) /* two bits for each stream: 0..2 = up to MCS ..., 3 = not at
				      all; the same coding in VHT and HE */
{
	u16 r = 0;
	for (int i = 0; i < 16; i += 2) {
		u16 a = peer >> i & 3, b = own >> i & 3;
		r |= (a == 3 || b == 3 ? 3 : min(a, b)) << i;
	}
	return r;
}

#define BOTH(peer, own) (peer = cpu_to_le16(both(le16_to_cpu(peer), le16_to_cpu(own))))

static u8 streams(__le16 m)
{
	u16 v = le16_to_cpu(m);
	for (int i = 7; i >= 0; i--)
		if ((v >> 2 * i & 3) != 3)
			return i + 1;
	return 0;
}

void caps_peer(struct wlan *w, const struct wlan_elems *e, struct ieee80211_supported_band *sb,
	       const struct cfg80211_chan_def *d, struct ieee80211_link_sta *ls)
{
	struct ieee80211_sta_ht_cap *h = &ls->ht_cap;
	struct ieee80211_sta_vht_cap *v = &ls->vht_cap;
	struct ieee80211_sta_he_cap *he = &ls->he_cap;
	const struct ieee80211_sband_iftype_data *own = ift(sb);
	u8 nss = 1;
	enum ieee80211_sta_rx_bandwidth most = IEEE80211_STA_RX_BW_20,
					chan = d->width == NL80211_CHAN_WIDTH_160
						       ? IEEE80211_STA_RX_BW_160
					       : d->width == NL80211_CHAN_WIDTH_80
						       ? IEEE80211_STA_RX_BW_80
					       : d->width == NL80211_CHAN_WIDTH_40
						       ? IEEE80211_STA_RX_BW_40
						       : IEEE80211_STA_RX_BW_20;
	memset(h, 0, sizeof(*h));
	memset(v, 0, sizeof(*v));
	memset(he, 0, sizeof(*he));
	ls->agg.max_amsdu_len = IEEE80211_MAX_MPDU_LEN_HT_BA;
	ls->smps_mode = IEEE80211_SMPS_OFF;
	if (d->width == NL80211_CHAN_WIDTH_20_NOHT)
		goto out;
	if (e->ht_cap.d && sb->ht_cap.ht_supported) {
		const struct ieee80211_ht_cap *p = (const void *)e->ht_cap.d;
		const struct ieee80211_sta_ht_cap *o = &sb->ht_cap;
		h->ht_supported = true;
		h->cap = le16_to_cpu(p->cap_info) &
			 (o->cap |
			  ~(IEEE80211_HT_CAP_LDPC_CODING | IEEE80211_HT_CAP_SUP_WIDTH_20_40 |
			    IEEE80211_HT_CAP_GRN_FLD | IEEE80211_HT_CAP_SGI_20 |
			    IEEE80211_HT_CAP_SGI_40 | IEEE80211_HT_CAP_DSSSCCK40));
		if (!(o->cap & IEEE80211_HT_CAP_TX_STBC))
			h->cap &= ~IEEE80211_HT_CAP_RX_STBC;
		if (!(o->cap & IEEE80211_HT_CAP_RX_STBC))
			h->cap &= ~IEEE80211_HT_CAP_TX_STBC;
		h->ampdu_factor = p->ampdu_params_info & IEEE80211_HT_AMPDU_PARM_FACTOR;
		h->ampdu_density = (p->ampdu_params_info & IEEE80211_HT_AMPDU_PARM_DENSITY) >> 2;
		h->mcs.tx_params = p->mcs.tx_params;
		h->mcs.rx_highest = p->mcs.rx_highest;
		for (int i = 0; i < 4; i++) {
			h->mcs.rx_mask[i] = o->mcs.rx_mask[i] & p->mcs.rx_mask[i];
			if (h->mcs.rx_mask[i])
				nss = max_t(u8, nss, i + 1);
		}
		ls->agg.max_amsdu_len = h->cap & IEEE80211_HT_CAP_MAX_AMSDU
						? IEEE80211_MAX_MPDU_LEN_HT_7935
						: IEEE80211_MAX_MPDU_LEN_HT_3839;
		if (h->cap & IEEE80211_HT_CAP_SUP_WIDTH_20_40)
			most = IEEE80211_STA_RX_BW_40;
	}
	if (e->vht_cap.d && h->ht_supported && sb->vht_cap.vht_supported) {
		const struct ieee80211_vht_cap *p = (const void *)e->vht_cap.d;
		const struct ieee80211_sta_vht_cap *o = &sb->vht_cap;
		u32 c = le32_to_cpu(p->vht_cap_info), x;
		x = c &
		    (IEEE80211_VHT_CAP_RXLDPC | IEEE80211_VHT_CAP_VHT_TXOP_PS |
		     IEEE80211_VHT_CAP_HTC_VHT | IEEE80211_VHT_CAP_MAX_A_MPDU_LENGTH_EXPONENT_MASK |
		     IEEE80211_VHT_CAP_VHT_LINK_ADAPTATION_VHT_UNSOL_MFB |
		     IEEE80211_VHT_CAP_VHT_LINK_ADAPTATION_VHT_MRQ_MFB |
		     IEEE80211_VHT_CAP_RX_ANTENNA_PATTERN | IEEE80211_VHT_CAP_TX_ANTENNA_PATTERN);
		x |= min(c & IEEE80211_VHT_CAP_MAX_MPDU_MASK,
			 o->cap & IEEE80211_VHT_CAP_MAX_MPDU_MASK) |
		     (c & o->cap &
		      (IEEE80211_VHT_CAP_SHORT_GI_80 | IEEE80211_VHT_CAP_SHORT_GI_160));
		if ((o->cap & IEEE80211_VHT_CAP_SUPP_CHAN_WIDTH_MASK) ==
		    IEEE80211_VHT_CAP_SUPP_CHAN_WIDTH_160MHZ)
			x |= c & IEEE80211_VHT_CAP_SUPP_CHAN_WIDTH_160MHZ;
		if (o->cap & IEEE80211_VHT_CAP_SU_BEAMFORMEE_CAPABLE)
			x |= c & (IEEE80211_VHT_CAP_SU_BEAMFORMER_CAPABLE |
				  IEEE80211_VHT_CAP_SOUNDING_DIMENSIONS_MASK);
		if (o->cap & IEEE80211_VHT_CAP_SU_BEAMFORMER_CAPABLE)
			x |= c & (IEEE80211_VHT_CAP_SU_BEAMFORMEE_CAPABLE |
				  IEEE80211_VHT_CAP_BEAMFORMEE_STS_MASK);
		if (o->cap & IEEE80211_VHT_CAP_MU_BEAMFORMEE_CAPABLE)
			x |= c & IEEE80211_VHT_CAP_MU_BEAMFORMER_CAPABLE;
		if (o->cap & IEEE80211_VHT_CAP_TXSTBC)
			x |= c & IEEE80211_VHT_CAP_RXSTBC_MASK;
		if (o->cap & IEEE80211_VHT_CAP_RXSTBC_MASK)
			x |= c & IEEE80211_VHT_CAP_TXSTBC;
		x |= c & IEEE80211_VHT_CAP_EXT_NSS_BW_MASK;
		v->vht_mcs = p->supp_mcs;
		BOTH(v->vht_mcs.rx_mcs_map, o->vht_mcs.tx_mcs_map);
		BOTH(v->vht_mcs.tx_mcs_map, o->vht_mcs.rx_mcs_map);
		if (streams(v->vht_mcs.rx_mcs_map)) { /* none at all: some devices send this
							 nonsense; then without VHT */
			v->vht_supported = true;
			v->cap = x;
			nss = max(nss, streams(v->vht_mcs.rx_mcs_map));
			most = c & (IEEE80211_VHT_CAP_SUPP_CHAN_WIDTH_MASK |
				    IEEE80211_VHT_CAP_EXT_NSS_BW_MASK)
				       ? IEEE80211_STA_RX_BW_160
				       : IEEE80211_STA_RX_BW_80;
			switch (x & IEEE80211_VHT_CAP_MAX_MPDU_MASK) {
			case IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_11454:
				ls->agg.max_amsdu_len = IEEE80211_MAX_MPDU_LEN_VHT_11454;
				break;
			case IEEE80211_VHT_CAP_MAX_MPDU_LENGTH_7991:
				ls->agg.max_amsdu_len = IEEE80211_MAX_MPDU_LEN_VHT_7991;
				break;
			default:
				ls->agg.max_amsdu_len = IEEE80211_MAX_MPDU_LEN_VHT_3895;
			}
		} else
			memset(v, 0, sizeof(*v));
	}
	if (w->he && e->he_cap.d && own &&
	    own->he_cap.has_he) { /* its size was checked by wlan_elems */
		const struct ieee80211_he_cap_elem *p = (const void *)e->he_cap.d;
		const struct ieee80211_sta_he_cap *o = &own->he_cap;
		u8 n = ieee80211_he_mcs_nss_size(p),
		   m = ieee80211_he_ppe_size(e->he_cap.d[sizeof(*p) + n], p->phy_cap_info), w0;
		if (sizeof(*p) + n + m <= e->he_cap.n && n <= sizeof(he->he_mcs_nss_supp) &&
		    m <= sizeof(he->ppe_thres)) {
			he->has_he = true;
			he->he_cap_elem = *p;
			memcpy(&he->he_mcs_nss_supp, e->he_cap.d + sizeof(*p), n);
			if (p->phy_cap_info[6] & IEEE80211_HE_PHY_CAP6_PPE_THRESHOLD_PRESENT)
				memcpy(he->ppe_thres, e->he_cap.d + sizeof(*p) + n, m);
			BOTH(he->he_mcs_nss_supp.rx_mcs_80, o->he_mcs_nss_supp.tx_mcs_80);
			BOTH(he->he_mcs_nss_supp.tx_mcs_80, o->he_mcs_nss_supp.rx_mcs_80);
			w0 = p->phy_cap_info[0];
			if (w0 & o->he_cap_elem.phy_cap_info[0] &
			    IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G) {
				BOTH(he->he_mcs_nss_supp.rx_mcs_160, o->he_mcs_nss_supp.tx_mcs_160);
				BOTH(he->he_mcs_nss_supp.tx_mcs_160, o->he_mcs_nss_supp.rx_mcs_160);
			} else {
				he->he_cap_elem.phy_cap_info[0] &=
					~IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G;
				he->he_mcs_nss_supp.rx_mcs_160 = he->he_mcs_nss_supp.tx_mcs_160 =
					cpu_to_le16(0xffff);
			}
			he->he_cap_elem.phy_cap_info[0] &=
				~IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_80PLUS80_MHZ_IN_5G;
			he->he_mcs_nss_supp.rx_mcs_80p80 = he->he_mcs_nss_supp.tx_mcs_80p80 =
				cpu_to_le16(0xffff);
			w0 = he->he_cap_elem.phy_cap_info[0];
			nss = max(nss, streams(he->he_mcs_nss_supp.rx_mcs_80));
			if (sb->band == NL80211_BAND_2GHZ)
				most = w0 & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_IN_2G
					       ? IEEE80211_STA_RX_BW_40
					       : IEEE80211_STA_RX_BW_20;
			else
				most = w0 & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_160MHZ_IN_5G
					       ? IEEE80211_STA_RX_BW_160
				       : w0 & IEEE80211_HE_PHY_CAP0_CHANNEL_WIDTH_SET_40MHZ_80MHZ_IN_5G
					       ? IEEE80211_STA_RX_BW_80
					       : IEEE80211_STA_RX_BW_20;
			if (sb->band == NL80211_BAND_6GHZ && e->he_6g.d) {
				memcpy(&ls->he_6ghz_capa, e->he_6g.d, sizeof(ls->he_6ghz_capa));
				u16 l = le16_get_bits(ls->he_6ghz_capa.capa,
						      IEEE80211_HE_6GHZ_CAP_MAX_MPDU_LEN);
				ls->agg.max_amsdu_len = l == 2   ? IEEE80211_MAX_MPDU_LEN_VHT_11454
							: l == 1 ? IEEE80211_MAX_MPDU_LEN_VHT_7991
								 : IEEE80211_MAX_MPDU_LEN_VHT_3895;
			}
		}
	}
out:
	ls->rx_nss = nss;
	ls->bandwidth = min(most, chan);
	if (ls->sta)
		ls->sta->cur = &ls->agg;
}
