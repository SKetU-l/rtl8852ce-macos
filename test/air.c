// SPDX-License-Identifier: GPL-2.0-only
#include "test.h"
#include <net/mac80211.h>
#include "../src/wlan/crypto.h"
#include "air.h"
#define BAD_FRAME                                                  \
	({                                                         \
		if (fw.tx_bad++ < 3)                               \
			printf("bad frame: air.c:%d\n", __LINE__); \
	})
void bip_mic(const u8 key[16], const u8 *f, size_t n, u8 mic[8]);
struct air_ap air[AIR_MAX];
static const u8 bcast[6] = {255, 255, 255, 255, 255, 255};

void air_reset(void)
{
	memset(air, 0, sizeof(air));
}

struct air_ap *air_add(const char *ssid, const char *psk, int ch, int band, u8 akm)
{
	for (int i = 0; i < AIR_MAX; i++)
		if (!air[i].on) {
			struct air_ap *a = &air[i];
			memset(a, 0, sizeof(*a));
			a->on = true;
			a->psk = psk;
			a->akm = akm;
			a->ch = ch;
			a->band = band;
			a->qos = a->ht = true;
			a->vht = band > 0;
			a->he = true;
			strscpy(a->ssid, ssid, 33);
			u8 b[6] = {2, 0xaa, 0, 0, band, i + 1};
			memcpy(a->bssid, b, 6);
			a->tk_idx = 1;
			ap_init(&a->k, akm ? akm : AKM_PSK, false);
			memcpy(a->k.aa, b, 6);
			if (psk)
				wpa_psk(psk, strlen(psk), (const u8 *)ssid, strlen(ssid), a->k.pmk);
			a->privacy = psk != NULL;
			return a;
		}
	return NULL;
}

/* the network's RSN element (and RSNX) for a kind of protection */
void air_sec(struct air_ap *a, int kind, bool h2e)
{
	static const u8 head[] = {0x30, 0, 1, 0, 0, 0x0f, 0xac, 4, 1, 0, 0, 0x0f, 0xac, 4};
	u8 *p = a->k.rsn;
	int n = 0;
	u8 akm[3];
	if (kind == SEC_MIXED || kind == SEC_PSK_CAN || kind == SEC_PSK_MUST)
		akm[n++] = AKM_PSK;
	if (kind == SEC_PSK_CAN || kind == SEC_PSK256_MUST)
		akm[n++] = AKM_PSK_SHA256;
	if (kind == SEC_SAE || kind == SEC_MIXED)
		akm[n++] = AKM_SAE;
	a->mfp = kind == SEC_MIXED || kind == SEC_PSK_CAN ? 1 : 2;
	a->h2e = h2e;
	a->sae_pw = a->psk;
	a->akms = 0;
	memcpy(p, head, sizeof(head));
	p += sizeof(head);
	*p++ = n;
	*p++ = 0;
	for (int i = 0; i < n; i++) {
		memcpy(p, "\x00\x0f\xac", 3);
		p[3] = akm[i];
		p += 4;
		a->akms |= RSNBIT(akm[i]);
	}
	*p++ = RSN_MFPC | (a->mfp == 2 ? RSN_MFPR : 0);
	*p++ = 0;
	*p++ = 0;
	*p++ = 0;
	memcpy(p, "\x00\x0f\xac\x06", 4);
	p += 4;
	a->k.rsn_len = p - a->k.rsn;
	a->k.rsn[1] = a->k.rsn_len - 2;
	if (h2e) {
		memcpy(a->k.rsnx, "\xf4\x01\x20", 3);
		a->k.rsnx_len = 3;
	} else
		a->k.rsnx_len = 0;
}

static size_t el(u8 *p, u8 id, const void *d, size_t n)
{
	p[0] = id;
	p[1] = n;
	memcpy(p + 2, d, n);
	return n + 2;
}

size_t air_hdr(struct air_ap *a, u8 *f, u16 fc, const u8 *da)
{
	put_unaligned_le16(fc, f);
	put_unaligned_le16(0, f + 2);
	memcpy(f + 4, da, 6);
	memcpy(f + 10, a->bssid, 6);
	memcpy(f + 16, a->bssid, 6);
	put_unaligned_le16(a->seq++ << 4, f + 22);
	return 24;
}

/* Wi-Fi 6: abilities, operation (on 5 GHz with the channel's width once more), the times for asked
 * sending */
static size_t ax_caps(struct air_ap *a, u8 *p)
{
	u8 *q = p, e[64];
	struct ieee80211_he_cap_elem c = {
		.mac_cap_info = {1, 0, 8, 2, 0, 0},
		.phy_cap_info = {a->band ? a->width == 160 ? 0x0c : 0x04 : 0x02, 0x60, 0, 0, 0, 0,
				 0, 0, 0, 0, 0}};
	u32 par = 4 | (u32)(a->color ? a->color : 7) << 24 | 1023 << 4;
	int n;
	e[0] = 35;
	memcpy(e + 1, &c, sizeof(c));
	n = 1 + sizeof(c);
	u16 map = a->ax == 2 ? 0xffff : a->ax == 4 ? 0xffea : 0xfffa;
	put_unaligned_le16(map, e + n);
	put_unaligned_le16(map, e + n + 2);
	n += 4;
	if (a->width == 160) {
		put_unaligned_le16(map, e + n);
		put_unaligned_le16(map, e + n + 2);
		n += 4;
	}
	q += el(q, 255, e, n);
	if (a->band == 1)
		par |= IEEE80211_HE_OPERATION_VHT_OPER_INFO;
	if (a->band == 2)
		par |= IEEE80211_HE_OPERATION_6GHZ_OP_INFO;
	e[0] = 36;
	put_unaligned_le32(par, e + 1);
	put_unaligned_le16(a->ax == 4 ? 0xffc0 : 0xfffc, e + 5);
	n = 7;
	if (a->band == 1) {
		e[7] = 1;
		e[8] = a->ch < 149 ? ((a->ch - 36) / 16) * 16 + 42 : 155;
		e[9] = a->width == 160 ? 50 : 0;
		n = 10;
	}
	if (a->band == 2) {
		int m = ((a->ch - 1) / 16) * 16 + 7, w = ((a->ch - 1) / 32) * 32 + 15;
		e[7] = a->ch;
		e[8] = (a->width == 160 ? 3 : a->width == 20 ? 0 : 2) | a->power << 3;
		e[9] = a->width == 20 ? a->ch : m;
		e[10] = a->width == 160 ? w : 0;
		e[11] = 6;
		n = 12;
	}
	if (a->ax != 3)
		q += el(q, 255, e, n);
	e[0] = 38;
	e[1] = a->mu_count & 15;
	static const u8 rec[12] = {0, 0xa4, 8, 0x20, 0xa4, 8, 0x40, 0x43, 8, 0x60, 0x32, 8};
	memcpy(e + 2, rec, 12);
	q += el(q, 255, e, 14);
	if (a->band == 2) {
		e[0] = 59;
		put_unaligned_le16(0x06b8 | 0x1000, e + 1);
		q += el(q, 255, e, 3);
	}
	return q - p;
}

static size_t caps(struct air_ap *a, u8 *p)
{
	u8 *q = p;
	if (a->ht && !a->refuse_ht && a->band < 2) {
		struct ieee80211_ht_cap h = {.cap_info = cpu_to_le16(0x086e | (a->band ? 2 : 0)),
					     .ampdu_params_info = 0x17};
		h.mcs.rx_mask[0] = h.mcs.rx_mask[1] = 0xff;
		h.mcs.tx_params = 1;
		q += el(q, 45, &h, 26);
		struct ieee80211_ht_operation o = {.primary_chan = a->ch};
		if (a->band == 1)
			o.ht_param = (a->ch / 4) & 1 ? 5 : 7;
		q += el(q, 61, &o, 22);
	}
	if (a->vht && !a->refuse_ht && a->band == 1) {
		struct ieee80211_vht_cap v = {.vht_cap_info = cpu_to_le32(0x0f8001b2)};
		v.supp_mcs.rx_mcs_map = v.supp_mcs.tx_mcs_map = cpu_to_le16(0xfffa);
		q += el(q, 191, &v, 12);
		if (a->width == 160)
			v.vht_cap_info |= cpu_to_le32(4 | 0x40);
		int c = a->ch < 149 ? ((a->ch - 36) / 16) * 16 + 42 : 155;
		u8 o[5] = {1, c, a->width == 160 ? 50 : 0, 0, 0};
		q += el(q, 192, o, 5);
	}
	if (a->ax && !a->refuse_ht)
		q += ax_caps(a, q);
	return q - p;
}

static int strcmp_(const char *a, const char *b)
{
	while (*a && *a == *b)
		a++, b++;
	return *a - *b;
}

void air_child(struct air_ap *big, struct air_ap *a, int index)
{
	big->bssid[3] = 7;
	big->bssid[5] &= 0xf8;
	memcpy(big->k.aa, big->bssid, 6);
	memcpy(a->bssid, big->bssid, 6);
	a->bssid[5] += index;
	memcpy(a->k.aa, a->bssid, 6);
	big->speaks = a;
	a->in = big;
}

size_t air_beacon(struct air_ap *a, u8 *f, bool resp)
{
	u8 *p = f + air_hdr(a, f, resp ? 0x50 : 0x80, bcast), *s = p;
	put_unaligned_le64(osal_ns() / 1000, p);
	put_unaligned_le16(100, p + 8);
	put_unaligned_le16(1 | (a->privacy ? 0x10 : 0) | 0x400, p + 10);
	p += 12;
	(void)s;
	bool hide = a->hidden && !resp;
	u8 z[32] = {0};
	p += el(p, 0, hide ? (void *)z : a->ssid, strlen(a->ssid));
	static const u8 r2[8] = {0x82, 0x84, 0x8b, 0x96, 12, 18, 24, 36},
			r5[8] = {0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108}, x[4] = {48, 72, 96, 108};
	p += el(p, 1, a->band ? r5 : r2, 8);
	u8 c = a->ch;
	if (a->band < 2)
		p += el(p, 3, &c, 1);
	if (!resp) {
		u8 t[4] = {0, 1, 0, 0};
		p += el(p, 5, t, 4);
	}
	if (!a->band)
		p += el(p, 50, x, 4);
	if (a->psk && !a->rsn_none) {
		u8 r[64];
		int n = a->k.rsn_len;
		memcpy(r, a->k.rsn, n);
		if (a->group_cipher)
			r[7] = a->group_cipher;
		memcpy(p, r, n);
		p += n;
		memcpy(p, a->k.rsnx, a->k.rsnx_len);
		p += a->k.rsnx_len;
	}
	p += caps(a, p);
	if (a->qos) {
		static const u8 w[24] = {0,    0x50, 0xf2, 2, 1,    1,    0x80, 0,
					 3,    0xa4, 0,    0, 0x27, 0xa4, 0,    0,
					 0x42, 0x43, 0x5e, 0, 0x62, 0x32, 0x2f, 0};
		p += el(p, 221, w, 24);
	}
	if (a->csa_left > 0 && a->csa_kind < 2) {
		u8 x[4] = {a->csa_mode, a->csa_ch, a->csa_left},
		   y[4] = {a->csa_mode, a->band ? 115 : 81, a->csa_ch, a->csa_left};
		p += a->csa_kind ? el(p, 60, y, 4) : el(p, 37, x, 3);
	}
	if (a->tells) {
		struct air_ap *t = a->tells;
		u8 e[17] = {0, 13,
			    131 + (t->width == 20    ? 0
				   : t->width == 160 ? 3
						     : 2),
			    t->ch, 255};
		memcpy(e + 5, t->bssid, 6);
		put_unaligned_le32(~crc32_le(~0, t->ssid, strlen(t->ssid)), e + 11);
		e[15] = 0x40 | (strcmp_(t->ssid, a->ssid) ? 0 : 2) | (t->speaks ? 0x0c : 0);
		e[16] = 0x80;
		p += el(p, 201, e, 17);
	} /* reduced neighbor report */
	if (a->speaks) {
		struct air_ap *c = a->speaks;
		u8 e[250] = {3, 0}, *q = e + 3;
		put_unaligned_le16(1 | (c->privacy ? 0x10 : 0), q + 2);
		q[0] = 83;
		q[1] = 2;
		q += 4;
		q += el(q, 0, c->ssid, strlen(c->ssid));
		q[0] = 85;
		q[1] = 3;
		q[2] = c->bssid[5] - a->bssid[5];
		q[3] = 2;
		q[4] = 0;
		q += 5;
		memcpy(q, c->k.rsn, c->k.rsn_len);
		q += c->k.rsn_len;
		memcpy(q, c->k.rsnx, c->k.rsnx_len);
		q += c->k.rsnx_len;
		e[2] = q - e - 3;
		p += el(p, 71, e, q - e);
	} /* the one it speaks for */
	memcpy(p, a->pad_ie, a->pad_len);
	return p + a->pad_len - f;
}

void air_send(struct air_ap *a, const u8 *f, u32 n, bool dec)
{
	struct fw_rx r = {.rate = a->band ? 4 : 0,
			  .dec = dec,
			  .rssi = a->dbm ? (a->dbm + 110) * 2 : 0}; /* dbm: 0 = -40 */
	fw_rx_frame(f, n, &r);
}

void air_scan(int ch, int band, const u8 *q, u32 n)
{
	u8 f[1200];
	struct wlan_elems e;
	for (int i = 0; i < AIR_MAX; i++) {
		struct air_ap *a = &air[i];
		if (!a->on || a->silent || a->in || a->ch != ch || a->band != band)
			continue;
		if (!q) {
			air_send(a, f, air_beacon(a, f, false), false);
			continue;
		}
		if (n < 26 || q[0] != 0x40) {
			BAD_FRAME;
			continue;
		}
		wlan_elems(q + 24, n - 24, &e);
		if (!e.whole || !e.ssid.d || !e.rates.d) {
			BAD_FRAME;
			continue;
		}
		if (a->band == 2 && (e.ht_cap.d || e.vht_cap.d || !e.he_cap.d || !e.he_6g.d)) {
			printk_("BUG: ", "a wrong question on 6 GHz");
			BAD_FRAME;
		}
		if (memcmp(q + 16, bcast, 6)) {
			if (memcmp(q + 16, a->bssid, 6))
				continue;
			a->told_active++;
		}
		a->probes++;
		if (e.ssid.n ? e.ssid.n == strlen(a->ssid) && !memcmp(e.ssid.d, a->ssid, e.ssid.n)
			     : !a->hidden)
			air_send(a, f, air_beacon(a, f, true), false);
	}
}

static u16 mypn(struct air_ap *a, u8 *p, u64 pn, int id)
{
	p[0] = pn;
	p[1] = pn >> 8;
	p[2] = 0;
	p[3] = 0x20 | id << 6;
	p[4] = pn >> 16;
	p[5] = pn >> 24;
	p[6] = pn >> 32;
	p[7] = pn >> 40;
	return 8;
}

/* does the card hold this key? Else the frame comes up as it is, not decrypted */
static bool card_has(const u8 *k)
{
	for (int i = 0; i < ARRAY_SIZE(fw.key); i++)
		if (fw.key[i].set && fw.key[i].type == 6 && !memcmp(fw.key[i].key, k, 16))
			return true;
	return false;
}

void air_mgmt(struct air_ap *a, u8 *f, u32 n)
{
	if (!a->ptk_on || !a->k.mfp) {
		air_send(a, f, n, false);
		return;
	}
	u8 g[600];
	memcpy(g, f, 24);
	g[1] |= 0x40;
	mypn(a, g + 24, ++a->txmpn, 0);
	memcpy(g + 32, f + 24, n - 24);
	memset(g + n + 8, 0x66, 8);
	air_send(a, g, n + 16, card_has(a->tk));
}

void air_leave_all(struct air_ap *a, u16 why, int forge)
{
	u8 f[64];
	mock_lock();
	size_t n = air_hdr(a, f, 0xc0, bcast);
	put_unaligned_le16(why, f + n);
	n += 2;
	if (forge != 1) {
		u64 pn = forge == 3 ? 0 : ++a->txipn;
		f[n] = 76;
		f[n + 1] = 16;
		put_unaligned_le16(4 + a->k.igtk_idx, f + n + 2);
		for (int i = 0; i < 6; i++)
			f[n + 4 + i] = pn >> 8 * i;
		memset(f + n + 10, 0, 8);
		n += 18;
		bip_mic(a->k.igtk, f, n, f + n - 8);
		if (forge == 2)
			f[n - 1] ^= 1;
	}
	if (!forge)
		a->authed = a->assoced = a->ptk_on = a->open = false;
	air_send(a, f, n, false);
	mock_unlock();
}

void air_forge(struct air_ap *a, u16 why, bool dis)
{
	u8 f[40];
	mock_lock();
	size_t n = air_hdr(a, f, dis ? 0xa0 : 0xc0, a->sta);
	put_unaligned_le16(why, f + n);
	air_send(a, f, n + 2, false);
	mock_unlock();
}

void air_query(struct air_ap *a)
{
	u8 f[64];
	mock_lock();
	size_t n = air_hdr(a, f, 0xd0, a->sta);
	f[n] = 8;
	f[n + 1] = 0;
	put_unaligned_le16(++a->sq_id, f + n + 2);
	air_mgmt(a, f, n + 4);
	mock_unlock();
}

void air_data(struct air_ap *a, const u8 *dst, const u8 *src, u16 type, const void *d, u32 n)
{
	static u8 f[2600];
	bool mc = dst[0] & 1, enc = a->ptk_on, q = a->qos && !mc;
	u32 h = 24;
	if (n > 2300)
		return;
	put_unaligned_le16(0x0208 | (q ? 0x80 : 0) | (enc ? 0x4000 : 0), f);
	put_unaligned_le16(0, f + 2);
	memcpy(f + 4, dst, 6);
	memcpy(f + 10, a->bssid, 6);
	memcpy(f + 16, src, 6);
	bool key = type == 0x888e; /* key messages go in class 7, as hostapd and others send them:
				      they do not wait for the data */
	put_unaligned_le16((q ? key ? a->vseq++ : a->qseq++ : a->seq++) << 4, f + 22);
	if (q) {
		f[24] = key ? 7 : 0;
		f[25] = 0;
		h = 26;
	}
	if (enc)
		h += mypn(a, f + h, mc ? ++a->grppn : ++a->txpn, mc ? a->k.gtk_idx : 0);
	static const u8 snap[6] = {0xaa, 0xaa, 3};
	memcpy(f + h, snap, 6);
	put_unaligned_be16(type, f + h + 6);
	memcpy(f + h + 8, d, n);
	h += 8 + n;
	if (enc) {
		memset(f + h, 0x55, 8);
		h += 8;
	}
	air_send(a, f, h, enc && card_has(mc ? a->k.gtk : a->tk));
}

static void eapol(struct air_ap *a, const u8 *d, size_t n)
{
	air_data(a, a->sta, a->bssid, 0x888e, d, n);
}

void air_rekey(struct air_ap *a)
{
	u8 b[700];
	mock_lock();
	osal_random(a->k.gtk, 16);
	if (a->k.mfp) {
		osal_random(a->k.igtk, 16);
		a->k.igtk_idx ^= 1;
		a->txipn = 0;
	}
	a->k.gtk_idx = 3 - a->k.gtk_idx;
	memset(a->k.rsc, 0, 8);
	a->grppn = 0;
	size_t n = ap_group(&a->k, b);
	a->m_stage = 6;
	eapol(a, b, n);
	mock_unlock();
}

/* new pairwise keys while connected: the four messages go under the old key, from message 4 on the
 * new one counts, and the packet numbers begin again */
void air_rekey_pair(struct air_ap *a)
{
	u8 b[200];
	mock_lock();
	a->m_stage = 2;
	a->m_try = 0;
	a->m_sent = osal_ns();
	size_t n = ap_msg1(&a->k, b);
	eapol(a, b, n);
	mock_unlock();
}

void air_csa(struct air_ap *a, int ch, int count, int mode, int kind)
{
	u8 f[64];
	mock_lock();
	a->csa_ch = ch;
	a->csa_left = count;
	a->csa_mode = mode;
	a->csa_kind = kind;
	if (kind == 2) {
		u32 n = air_hdr(a, f, 0xd0, a->sta);
		u8 x[7] = {0, 4, 37, 3, mode, ch, count};
		memcpy(f + n, x, 7);
		air_mgmt(a, f, n + 7);
	}
	mock_unlock();
}

void air_deauth(struct air_ap *a, u16 why, bool dis)
{
	u8 f[40];
	mock_lock();
	size_t n = air_hdr(a, f, dis ? 0xa0 : 0xc0, a->sta);
	put_unaligned_le16(why, f + n);
	air_mgmt(a, f, n + 2);
	a->authed = a->assoced = a->ptk_on = a->open = false;
	mock_unlock();
}

static void gotdata(struct air_ap *a, const struct fw_tx *t)
{
	const u8 *f = t->f;
	u16 fc = get_unaligned_le16(f);
	u32 h = fc & 0x80 ? 26 : 24, n = t->n;
	if (fc & 0x8000) {
		if (!a->ax_ok || !(fc & 0x80)) {
			printk_("BUG: ", "a control field for a network without Wi-Fi 6");
			BAD_FRAME;
			return;
		}
		h += 4;
		a->htc++;
	}
	if (!(fc & 0x0100)) {
		BAD_FRAME;
		return;
	}
	if (fc & 0x40) {
		a->nulls++;
		return;
	}
	a->macid = t->macid;
	if (n < h + 8 || (!(fc & 0x80 && f[24] & 0x80) && memcmp(f + h, "\xaa\xaa\x03\0\0\0", 6))) {
		BAD_FRAME;
		return;
	}
	bool am = fc & 0x80 && f[24] & 0x80;
	u16 type = get_unaligned_be16(f + h + 6);
	const u8 *d = f + h + 8;
	n -= h + 8;
	if (!!(fc & 0x4000) != a->ptk_on && type != 0x888e) {
		printk_("BUG: ", "data %s, key %s", fc & 0x4000 ? "encrypted" : "plain",
			a->ptk_on ? "in use" : "not in use");
		BAD_FRAME;
		return;
	}
	if (fc & 0x4000) {
		u64 pn = 0;
		for (int i = 0; i < 6; i++)
			pn = pn << 8 | t->pn[i];
		const struct fw_key *k = &fw.key[t->cam];
		bool found = k->set && k->type == 6 && !memcmp(k->key, a->tk, 16);
		int cl = fc & 0x80 ? f[24] & 15
				   : 0; /* the standard counts for each class by itself: classes
					   travel in different queues and overtake each other. Two
					   frames with one number are always wrong */
		if (!t->sec || !found || !pn || pn <= a->clpn[cl]) {
			printk_("BUG: ",
				"encryption: asked for %d, key in the card %d, class %d type %04x "
				"number %llu after %llu",
				t->sec, found, cl, type, pn, a->clpn[cl]);
			BAD_FRAME;
		}
		if (pn <= a->rxpn) {
			a->overtook++;
			if (a->overtook < 20)
				printf("overtaken: class %d type %04x number %llu came after %llu, "
				       "stage %d\n",
				       cl, type, pn, a->rxpn, a->m_stage);
			if (type != 0x888e && cl != 7)
				a->overtook_data++;
		} else
			a->rxpn = pn;
		a->clpn[cl] = pn;
	}
	if (am)
		type = 0;
	if (type == 0x888e) {
		u8 b[700];
		int m = ap_rx(&a->k, d, n);
		a->rx_eapol++;
		if (a->no_eapol)
			return;
		if (m == 2 && a->m_stage == 2) {
			u16 kd = get_unaligned_be16(d + 97);
			if (kd > n - 99 || !kd)
				BAD_FRAME;
			{
				struct wlan_elems e;
				wlan_elems(a->assoc_ie, a->assoc_ie_len, &e);
				u32 x = e.rsn.d ? e.rsn.n + 2 : 0, y = e.rsnx.d ? e.rsnx.n + 2 : 0;
				if (kd != x + y || (x && memcmp(d + 99, e.rsn.d - 2, x)) ||
				    (y && memcmp(d + 99 + x, e.rsnx.d - 2, y))) {
					printk_("BUG: ", "message 2 tells something else than the "
							 "association");
					BAD_FRAME;
				}
			} /* as an access point checks it */
			a->m_stage = 4;
			a->m_try = 0;
			a->m_sent = osal_ns();
			size_t l = ap_msg3(&a->k, b);
			eapol(a, b, l);
		} else if (m == 4 && a->m_stage == 4) {
			a->m_stage = 5;
			memcpy(a->tk, a->k.ptk + 32, 16);
			a->ptk_on = a->open = true;
			a->rxpn = a->txmpn = a->rxmpn = 0;
			memset(a->clpn, 0, sizeof(a->clpn));
			a->txpn = 0;
			a->grppn = 9;
		} else if (m == 6 && a->m_stage == 6)
			a->m_stage = 5;
		else
			a->dropped++;
		return;
	}
	if (!a->open) {
		BAD_FRAME;
		return;
	}
	if (fc & 0x80 && !(f[24] & 15)) { /* class 0: numbers without a gap; aggregated only after
					     an agreement, from its first number on */
		u16 sn = get_unaligned_le16(f + 22) >> 4;
		if (a->ba_on & 1) {
			if (sn != a->ba_next)
				a->gaps++;
			a->ba_next = (sn + 1) & 0xfff;
		}
		if (t->agg) {
			a->agg++;
			if (!(a->ba_on & 1)) {
				printk_("BUG: ", "aggregated without an agreement");
				BAD_FRAME;
			}
		}
	}
	if (am) {
		if (a->ba_mode == 3 || !(a->ba_on & 1)) {
			printk_("BUG: ", "A-MSDU without an agreement");
			BAD_FRAME;
		}
		if (memcmp(f + 16, a->bssid, 6))
			BAD_FRAME;
		const u8 *p = f + h, *e = f + t->n;
		int k = 0;
		a->amsdu++;
		while (e - p >= 14) {
			u16 l = get_unaligned_be16(p + 12);
			if (l < 8 || l > e - p - 14 || memcmp(p + 14, "\xaa\xaa\x03\0\0\0", 6)) {
				printk_("BUG: ", "A-MSDU part of %u bytes", l);
				BAD_FRAME;
				return;
			}
			a->rx_data++;
			k++;
			if (a->sink)
				a->sink(a, p + 22, l - 8);
			if (e - p <= 14 + l)
				break;
			p += (14 + l + 3) & ~3;
		}
		if (k < 2)
			BAD_FRAME;
		return;
	}
	if (a->sink)
		a->sink(a, d, n);
	a->rx_data++;
	if (n + 14 <= sizeof(a->last)) {
		memcpy(a->last, f + 16, 6);
		memcpy(a->last + 6, f + 10, 6);
		put_unaligned_be16(type, a->last + 12);
		memcpy(a->last + 14, d, n);
		a->last_len = n + 14;
	}
}

/* SAE, the access point's half. The same mathematics as the station's (src/wlan/sae.c, checked with
 * the standard's vectors), other decisions */
static void sae_say(struct air_ap *a, u16 seq, u16 st, const u8 *d, u32 dn)
{
	u8 r[500];
	u32 n = air_hdr(a, r, 0xb0, a->sta);
	put_unaligned_le16(3, r + n);
	put_unaligned_le16(seq, r + n + 2);
	put_unaligned_le16(st, r + n + 4);
	memcpy(r + n + 6, d, dn);
	air_send(a, r, n + 6 + dn, false);
}

static void sae_auth(struct air_ap *a, const u8 *f, u32 len)
{
	u16 seq = get_unaligned_le16(f + 26), st = get_unaligned_le16(f + 28);
	const u8 *p = f + 30;
	u32 n = len - 30;
	u8 b[SAE_COMMIT_MAX];
	memcpy(a->sta, f + 10, 6);
	memcpy(a->k.spa, f + 10, 6);
	if (seq == 1) {
		static const u8 tok[40] = "anti-clogging token of this accesspoint";
		const u8 *t = NULL;
		u32 tn = 0;
		struct sae x;
		a->sae_commits++;
		a->open_auth = false;
		if (st != (a->h2e ? 126 : 0) || n < SAE_COMMIT_LEN || get_unaligned_le16(p) != 19) {
			printk_("BUG: ", "commit: status %u, %u bytes", st, n);
			BAD_FRAME;
			return;
		}
		if (n > SAE_COMMIT_LEN) {
			if (a->h2e) {
				t = p + SAE_COMMIT_LEN;
				if (t[0] != 255 || t[1] != n - SAE_COMMIT_LEN - 2 || t[2] != 93)
					BAD_FRAME;
				tn = t[1] - 1;
				t += 3;
			} else {
				t = p + 2;
				tn = n - SAE_COMMIT_LEN;
			}
		}
		if (a->sae_status) {
			sae_say(a, 1, a->sae_status, p, 2);
			return;
		}
		if (a->sae_busy) {
			if (!t || tn != 40 || memcmp(t, tok, 40)) {
				put_unaligned_le16(19, b);
				if (a->h2e) {
					b[2] = 255;
					b[3] = 41;
					b[4] = 93;
					memcpy(b + 5, tok, 40);
				} else
					memcpy(b + 2, tok, 40);
				sae_say(a, 1, 76, b, a->h2e ? 45 : 42);
				return;
			}
			a->sae_tokens++;
			a->sae_busy--;
		} else if (t)
			BAD_FRAME;
		x = a->sae;
		if (a->sae_have && !sae_parse_commit(&x, p, n)) {
			if (a->lose_commit > 0) {
				a->lose_commit--;
				return;
			}
		} /* the same once more: ours is lost, or was */
		else {
			u8 pt[65];
			const char *pw = a->sae_pw;
			if (a->h2e && sae_derive_pt((u8 *)a->ssid, strlen(a->ssid), (u8 *)pw,
						    strlen(pw), NULL, pt))
				BAD_FRAME;
			if (sae_prepare_commit(&a->sae, a->bssid, a->sta, (u8 *)pw, strlen(pw),
					       a->h2e ? pt : NULL) ||
			    sae_parse_commit(&a->sae, p, n) || sae_process_commit(&a->sae)) {
				BAD_FRAME;
				return;
			}
			a->sae_have = true;
			a->sae_done = false;
			a->sae_rc = 0;
			if (a->lose_commit > 0) {
				a->lose_commit--;
				return;
			}
		}
		sae_say(a, 1, a->h2e ? 126 : 0, b, sae_write_commit(&a->sae, NULL, 0, b));
		return;
	}
	if (seq != 2 || st || n != SAE_CONFIRM_LEN || !a->sae_have) {
		BAD_FRAME;
		return;
	}
	a->sae_confirms++;
	u16 rc = get_unaligned_le16(p);
	if (rc <= a->sae_rc) {
		BAD_FRAME;
		return;
	} /* every repetition has a number of its own */
	if (sae_check_confirm(&a->sae, p, n)) {
		if (!a->sae_quiet)
			sae_say(a, 2, 15, b, 0);
		return;
	}
	a->sae_rc = rc;
	if (a->lose_confirm > 0) {
		a->lose_confirm--;
		return;
	}
	if (!a->sae_done) {
		a->sae_done = a->authed = true;
		a->assoced = a->ptk_on = a->open = false;
		memcpy(a->sae_pmk, a->sae.pmk, 32);
		memcpy(a->pmkid, a->sae.pmkid, 16);
		a->pmkid_have = true;
	}
	sae_say(a, 2, 0, b, sae_write_confirm(&a->sae, b));
}

/* which key management the station chose, and whether it may; its status code */
static int choose(struct air_ap *a, const struct wlan_elems *e, const struct rsn_info *ri)
{
	int k = ri->akm & (ri->akm - 1) || !(ri->akm & a->akms) ? 0
		: ri->akm == RSNBIT(AKM_SAE)                    ? AKM_SAE
		: ri->akm == RSNBIT(AKM_PSK)                    ? AKM_PSK
								: AKM_PSK_SHA256;
	u8 pm[32];
	if (!k) {
		BAD_FRAME;
		return 43;
	}
	if ((a->mfp == 2 || k == AKM_SAE) && !(ri->caps & RSN_MFPC)) {
		BAD_FRAME;
		return 31;
	}
	a->k.mfp = ri->caps & RSN_MFPC;
	if (a->k.mfp && ri->group_mgmt != CIPHER_BIP_CMAC) {
		BAD_FRAME;
		return 46;
	}
	if (!!e->rsnx.d != (a->h2e && k == AKM_SAE))
		BAD_FRAME;
	a->k.akm = k;
	if (k != AKM_SAE) {
		if (!a->open_auth)
			BAD_FRAME;
		wpa_psk(a->psk, strlen(a->psk), (u8 *)a->ssid, strlen(a->ssid), pm);
		memcpy(a->k.pmk, pm, 32);
		return 0;
	}
	if (a->open_auth) {
		const u8 *p = e->rsn.d;
		bool ok = e->rsn.n >= 38 && get_unaligned_le16(p + 20) == 1 && a->pmkid_have &&
			  !memcmp(p + 22, a->pmkid, 16);
		if (!ok) {
			a->pmkid_unknown++;
			return 53;
		}
		a->pmkid_used++;
	}
	memcpy(a->k.pmk, a->sae_pmk, 32);
	return 0;
}

void air_tx(const struct fw_tx *t)
{
	const u8 *f = t->f;
	u8 r[1200];
	struct air_ap *a = NULL;
	if (t->n < 24) {
		BAD_FRAME;
		return;
	}
	u16 fc = get_unaligned_le16(f);
	for (int i = 0; i < AIR_MAX; i++)
		if (air[i].on && !memcmp(air[i].bssid, f + 4, 6))
			a = &air[i];
	if (!a) {
		if ((fc & 0xfc) != 0x40)
			BAD_FRAME;
		return;
	}
	{
		int b, fr = fw_channel(&b),
		       want = a->band == 0   ? 2407 + 5 * a->ch
			      : a->band == 1 ? 5000 + 5 * a->ch
					     : 5950 + 5 * a->ch;
		if (b != a->band || fr < want - 80 || fr > want + 80) {
			printk_("BUG: ", "sent on %d MHz, the network is at %d", fr, want);
			BAD_FRAME;
			return;
		}
	}
	if (a->silent || a->deaf)
		return;
	if (a->drop_first) {
		a->drop_first = false;
		return;
	}
	if (a->csa_left > 0 && a->csa_mode && (fc & 0x4c) == 0x08)
		a->csa_wrong++; /* data although it asked for silence */
	if ((fc & 0x0c) == 0x08) {
		gotdata(a, t);
		return;
	}
	size_t n;
	{
		int cat = t->n > 24 ? f[24] & 0x7f : 0;
		bool rob = (fc & 0xf0) == 0xa0 || (fc & 0xf0) == 0xc0 ||
			   ((fc & 0xf0) == 0xd0 && cat != 4 && cat != 7);
		if (rob && a->ptk_on &&
		    a->k.mfp) { /* must be protected, with the pairwise key and a fresh number */
			u64 pn = 0;
			for (int i = 0; i < 6; i++)
				pn = pn << 8 | t->pn[i];
			const struct fw_key *k = &fw.key[t->cam];
			if (!(fc & 0x4000) || !t->sec || !k->set || k->type != 6 ||
			    memcmp(k->key, a->tk, 16) || pn <= a->rxmpn) {
				printk_("BUG: ",
					"management frame %02x: protected %d, by the card %d, "
					"number %llu after %llu",
					fc & 0xfc, !!(fc & 0x4000), t->sec, pn, a->rxmpn);
				BAD_FRAME;
				return;
			}
			a->rxmpn = pn;
			a->robust++;
		} else if (fc & 0x4000 && !a->ptk_on && fw.key[t->cam].set &&
			   !memcmp(fw.key[t->cam].key, a->tk, 16))
			return; /* on its way when we ended the connection */
		else if (fc & 0x4000) {
			printk_("BUG: ", "management frame %02x protected without reason",
				fc & 0xfc);
			BAD_FRAME;
		}
	}
	switch (fc & 0xf0) {
	case 0xb0:
		if (a->assoced && a->k.mfp && a->comeback) {
			a->waits++;
		}
		if (a->akms & RSNBIT(AKM_SAE) && t->n >= 30 && get_unaligned_le16(f + 24) == 3) {
			sae_auth(a, f, t->n);
			return;
		}
		a->open_auth = true;
		if (t->n < 30 || get_unaligned_le16(f + 24) || get_unaligned_le16(f + 26) != 1) {
			BAD_FRAME;
			return;
		}
		memcpy(a->sta, f + 10, 6);
		memcpy(a->k.spa, f + 10, 6);
		if (!(a->comeback && a->ptk_on))
			a->assoced = a->ptk_on = a->open = false;
		n = air_hdr(a, r, 0xb0, a->sta);
		put_unaligned_le16(0, r + n);
		put_unaligned_le16(2, r + n + 2);
		put_unaligned_le16(a->auth_status, r + n + 4);
		a->authed = !a->auth_status;
		air_send(a, r, n + 6, false);
		break;
	case 0x00:
	case 0x20: {
		struct wlan_elems e;
		struct rsn_info ri;
		const u8 *old = f + 28;
		bool re = (fc & 0xf0) == 0x20;
		u32 at = re ? 34 : 28;
		if (!a->authed || t->n < at) {
			BAD_FRAME;
			return;
		}
		wlan_elems(f + at, t->n - at, &e);
		int st = a->assoc_status;
		a->re = re;
		if (re)
			for (int i = 0; i < AIR_MAX; i++)
				if (air[i].on && !memcmp(air[i].bssid, old, 6)) {
					if (!st)
						air[i].authed = air[i].assoced = air[i].ptk_on =
							air[i].open = false;
					old = NULL;
					break;
				}
		if (re && old)
			BAD_FRAME; /* the wire tells the old one */
		if (!e.whole || e.ssid.n != strlen(a->ssid) ||
		    memcmp(e.ssid.d, a->ssid, e.ssid.n) || !e.rates.d ||
		    (a->in && !(e.ext_cap.n > 2 && e.ext_cap.d[2] & 0x40))) {
			BAD_FRAME;
			st = 1;
		}
		if (a->akms) {
			if (!e.rsn.d || !rsn_parse(e.rsn.d, e.rsn.n, &ri) ||
			    ri.pairwise != RSNBIT(CIPHER_CCMP)) {
				BAD_FRAME;
				st = 43;
			} else if (!st)
				st = choose(a, &e, &ri);
			if (!st && a->comeback) {
				a->comeback--;
				st = 30;
			}
		} else if (a->psk &&
			   (!e.rsn.d || !rsn_parse(e.rsn.d, e.rsn.n, &ri) ||
			    ri.pairwise != RSNBIT(CIPHER_CCMP) || ri.akm != RSNBIT(a->akm))) {
			BAD_FRAME;
			st = 43;
		}
		a->assoc_ie_len = min_t(u32, t->n - at, sizeof(a->assoc_ie));
		memcpy(a->assoc_ie, f + at, a->assoc_ie_len);
		a->ax_ok = false;
		if (e.he_cap.d) {
			int s6 = e.he_cap.d[6] & 0x0c, want = !a->band ? !(e.he_cap.d[6] & 2)
							      : a->width == 160 ? s6 == 0x0c
							      : a->width == 20  ? !s6
										: s6 == 0x04;
			if (a->ax != 1 || !want ||
			    (get_unaligned_le16(e.he_cap.d + 17) & 15) != 10 ||
			    (a->band == 2) != !!e.he_6g.d ||
			    (a->band == 2 && (e.ht_cap.d || e.vht_cap.d))) {
				printk_("BUG: ", "a wrong element of Wi-Fi 6: widths %02x",
					e.he_cap.d[6]);
				BAD_FRAME;
			}
			a->ax_ok = true;
		}
		n = air_hdr(a, r, re ? 0x30 : 0x10, a->sta);
		put_unaligned_le16(0x411, r + n);
		put_unaligned_le16(st, r + n + 2);
		put_unaligned_le16(0xc000 | (a->aid = 5), r + n + 4);
		n += 6;
		static const u8 rt[8] = {0x8c, 18, 0x98, 36, 0xb0, 72, 96, 108};
		n += el(r + n, 1, rt, 8);
		n += caps(a, r + n);
		if (st == 30)
			n += el(r + n, 56, "\x03\x64\x00\x00\x00", 5);
		if (a->qos) {
			static const u8 w[24] = {0,    0x50, 0xf2, 2, 1,    1,    0,    0,
						 3,    0xa4, 0,    0, 0x27, 0xa4, 0,    0,
						 0x42, 0x43, 0x5e, 0, 0x62, 0x32, 0x2f, 0};
			n += el(r + n, 221, w, 24);
		}
		air_send(a, r, n, false);
		if (st)
			return;
		a->assoced = true;
		a->next_beacon = osal_ns() + 50000000;
		if (!a->psk) {
			a->open = true;
			return;
		}
		if (!a->no_eapol) {
			u8 b[200];
			a->m_stage = 2;
			a->m_try = 0;
			a->m_sent = osal_ns();
			size_t l = ap_msg1(&a->k, b);
			eapol(a, b, l);
		}
		break;
	}
	case 0xc0:
	case 0xa0:
		a->deauths++;
		a->authed = a->assoced = a->ptk_on = a->open = false;
		break;
	case 0xd0: {
		const u8 *p = f + 24;
		u8 *q = r;
		if (t->n == 28 && p[0] == 8) {
			if (p[1] == 1) {
				if (get_unaligned_le16(p + 2) != a->sq_id)
					BAD_FRAME;
				a->sq_answered++;
			} else {
				a->sq_asked++;
				if (!a->sq_deaf) {
					n = air_hdr(a, r, 0xd0, a->sta);
					r[n] = 8;
					r[n + 1] = 1;
					memcpy(r + n + 2, p + 2, 2);
					air_mgmt(a, r, n + 4);
				}
			}
			break;
		}
		if (t->n < 28 || p[0] != 3)
			break;
		if (p[1] == 0)
			a->ba_want = (get_unaligned_le16(p + 3) >> 6) |
				     (t->n >= 36 && p[9] == 159 ? (p[11] >> 5) << 10 : 0);
		if (p[1] == 0 && t->n >= 33) {
			a->ba_asked++;
			if (a->ba_mode == 2)
				break;
			u16 par = get_unaligned_le16(p + 3);
			n = air_hdr(a, r, 0xd0, a->sta);
			q = r + n;
			q[0] = 3;
			q[1] = 1;
			q[2] = p[2];
			put_unaligned_le16(a->ba_mode == 1 ? 37 : 0, q + 3);
			put_unaligned_le16(a->ba_mode == 3 ? par & ~1 : par, q + 5);
			put_unaligned_le16(0, q + 7);
			if (a->ba_mode != 1 && !(par >> 2 & 15)) {
				a->ba_on |= 1;
				a->ba_next = get_unaligned_le16(p + 7) >> 4;
			}
			air_mgmt(a, r, n + 9);
		} else if (p[1] == 1 && t->n >= 33) {
			a->ba_rx_status = get_unaligned_le16(p + 3);
			a->ba_rx = !a->ba_rx_status;
			if (p[2] != a->ba_token)
				BAD_FRAME;
			a->ba_size = get_unaligned_le16(p + 5) >> 6;
		} else if (p[1] == 2) {
			u16 par = get_unaligned_le16(p + 2);
			a->ba_deleted++;
			if (par & 0x800)
				a->ba_on &= ~(1u << (par >> 12));
			else
				a->ba_rx = false;
		}
		break;
	}
	case 0x40:
		a->probes++;
		n = air_beacon(a, r, true);
		air_send(a, r, n, false);
		break;
	default:
		BAD_FRAME;
	}
}

void air_rate(struct air_ap *a, int mode, int mcs, int nss, int gi, int bw)
{
	u8 d[8];
	mock_lock();
	put_unaligned_le32(a->macid, d);
	put_unaligned_le32(mcs | (nss - 1) << 4 | mode << 8 | gi << 10 | bw << 13, d + 4);
	fw_c2h_raw(2, 1, 0, d, 8, 16);
	mock_unlock();
}

void air_tick(void)
{
	u8 f[1200];
	if (fw.scanning)
		return;
	for (int i = 0; i < AIR_MAX; i++) {
		struct air_ap *a = &air[i];
		if (!a->on || !a->assoced || a->silent)
			continue;
		if (!a->no_eapol && (a->m_stage == 2 || a->m_stage == 4) &&
		    osal_ns() > a->m_sent + 100000000ull) {
			u8 b[700];
			a->m_sent = osal_ns();
			if (++a->m_try > 3) {
				a->m_stage = 0;
				air_deauth(a, 15, false);
				continue;
			}
			size_t l = a->m_stage == 2 ? ap_msg1(&a->k, b) : ap_msg3(&a->k, b);
			eapol(a, b, l);
		}
		if (osal_ns() < a->next_beacon)
			continue;
		a->next_beacon = osal_ns() + 102400000;
		a->beacons++;
		{
			struct air_ap *b = a->in ? a->in : a;
			air_send(b, f, air_beacon(b, f, false), false);
		}
		if (a->csa_left > 0 && !--a->csa_left)
			a->ch = a->csa_ch;
	} /* its next beacon comes from the other channel, where nobody of ours listens yet */
}

/* for t_kext, which knows no Linux types: two networks in the air and the card's firmware running;
 * what it saw */
void user_air_start(void)
{
	fw_stop();
	air_reset();
	air_add("open one", NULL, 6, 0, 0);
	air_add("Home", "correct horse", 36, 1, 2);
	fw_start();
}

void user_air_stop(void)
{
	fw_stop();
}

int user_air_probes(void)
{
	return fw.probes;
}

int user_air_bad(void)
{
	return fw.tx_bad;
}

static struct air_ap *user_ap(void)
{
	for (int i = 0; i < AIR_MAX; i++)
		if (air[i].on && air[i].ptk_on)
			return &air[i];
	return &air[1];
}

int user_ap_got(void)
{
	return user_ap()->rx_data;
}

int user_ap_last(const void *p, unsigned long n)
{
	struct air_ap *a = user_ap();
	mock_lock();
	int r = a->last_len == n && !memcmp(a->last, p, n);
	mock_unlock();
	return r;
}

void user_ap_send(const unsigned char *p, unsigned long n)
{
	mock_lock();
	air_data(user_ap(), p, p + 6, p[12] << 8 | p[13], p + 14, n - 14);
	mock_unlock();
}

void user_hold(int on)
{
	fw.hold_tx = on;
	fw_kick();
}

void user_mac(unsigned char *p)
{
	static const u8 m[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
	memcpy(p, m, 6);
}

void user_psk(const char *pw, const char *ssid, unsigned char *key)
{
	wpa_psk(pw, strlen(pw), (const u8 *)ssid, strlen(ssid), key);
}

/* ---- block acknowledgement from the access point's side, class 0 ---- */
void air_addba(struct air_ap *a, u16 ssn, u16 size, u16 policy)
{
	u8 f[64];
	mock_lock();
	u32 n = air_hdr(a, f, 0xd0, a->sta);
	u8 *q = f + n;
	q[0] = 3;
	q[1] = 0;
	q[2] = ++a->ba_token;
	put_unaligned_le16(1 | policy << 1 | size << 6, q + 3);
	put_unaligned_le16(0, q + 5);
	put_unaligned_le16(ssn << 4, q + 7);
	a->ba_rx = false;
	a->ba_rx_status = -1;
	air_mgmt(a, f, n + 9);
	mock_unlock();
}

void air_delba(struct air_ap *a, bool initiator)
{
	u8 f[64];
	mock_lock();
	u32 n = air_hdr(a, f, 0xd0, a->sta);
	u8 *q = f + n;
	q[0] = 3;
	q[1] = 2;
	put_unaligned_le16(initiator ? 0x800 : 0, q + 2);
	put_unaligned_le16(1, q + 4);
	if (initiator)
		a->ba_rx = false;
	else
		a->ba_on = 0;
	air_mgmt(a, f, n + 6);
	mock_unlock();
}

void air_bar(struct air_ap *a, u16 ssn)
{
	u8 f[20];
	mock_lock();
	put_unaligned_le16(0x0084, f);
	put_unaligned_le16(0, f + 2);
	memcpy(f + 4, a->sta, 6);
	memcpy(f + 10, a->bssid, 6);
	put_unaligned_le16(5, f + 16);
	put_unaligned_le16(ssn << 4, f + 18);
	air_send(a, f, 20, false);
	mock_unlock();
}

void air_mpdu(struct air_ap *a, u16 seq, u64 pn, const void *d, u32 n, bool retry)
{
	static u8 f[2600];
	u32 h = 26;
	mock_lock();
	put_unaligned_le16(0x4288 | (retry ? 0x0800 : 0), f);
	put_unaligned_le16(0, f + 2);
	memcpy(f + 4, a->sta, 6);
	memcpy(f + 10, a->bssid, 6);
	memset(f + 16, 9, 6);
	f[16] = 2;
	put_unaligned_le16((seq & 0xfff) << 4, f + 22);
	f[24] = f[25] = 0;
	h += mypn(a, f + h, pn, 0);
	memcpy(f + h, "\xaa\xaa\x03\0\0\0\x08\0", 8);
	memcpy(f + h + 8, d, n);
	h += 8 + n;
	memset(f + h, 0x55, 8);
	air_send(a, f, h + 8, card_has(a->tk));
	mock_unlock();
}
