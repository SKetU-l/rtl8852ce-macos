// SPDX-License-Identifier: GPL-2.0-only
/* The whole way: the real rtw89 driver on the mock card, our station layer on top, access points in
 * the air. */
#include "test.h"
#include <net/mac80211.h>
#include "../src/rtw89/core.h"
#include "../src/rtw89/reg.h"
#include "../src/rtw89/pci.h"
#include "../src/rtw89/mac.h"
#include "../src/rtw89/ps.h"
#include "../src/rtw89/phy.h"
#include "../src/wlan/wlan.h"
#include "../src/wlan/crypto.h"
#include "air.h"
#include "../src/shim/ifc.h"
extern struct pci_driver *shim_pci_driver_rtw89_8852ce_driver;
static struct pci_dev P;
static struct wlan *W;
static volatile int scans, aborted, rxn, gone;
static volatile enum wlan_state st;
static volatile enum wlan_why why;
static volatile u16 code;
static u8 last[2400];
static volatile u32 lastn;
static long live0, dma0;

static void ev_scan(void *a, bool ab)
{
	aborted = ab;
	scans++;
}

static void ev_state(void *a, enum wlan_state s, enum wlan_why w, u16 c)
{
	st = s;
	if (w) {
		why = w;
		code = c;
	}
	if (s == WLAN_IDLE)
		gone++;
}

static void ev_rx(void *a, struct sk_buff *s)
{
	lastn = s->len;
	memcpy(last, s->data, min_t(u32, s->len, sizeof(last)));
	rxn++;
	kfree_skb(s);
}

#define UNTIL(c, ms)                                              \
	({                                                        \
		bool _ok = false;                                 \
		for (int _i = 0; _i < (ms) && !(_ok = (c)); _i++) \
			osal_sleep_us(1000);                      \
		_ok;                                              \
	})

static bool up(void)
{
	static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
	int tr = mock.trace;
	live0 = osal_live;
	dma0 = osal_dma_live;
	user_mem_mark(0);
	mock_reset();
	mock.trace = tr;
	air_reset();
	shim_start();
	fw_start();
	memset(&P, 0, sizeof(P));
	P.vendor = 0x10ec;
	P.device = 0xc852;
	user_log_clear();
	int r = shim_pci_driver_rtw89_8852ce_driver->probe(
		&P, shim_pci_driver_rtw89_8852ce_driver->id_table);
	CHECKF(!r, "%d", r);
	if (r)
		return false;
	W = hw_to_wlan((struct ieee80211_hw *)pci_get_drvdata(&P));
	r = wlan_up(W, &ev);
	CHECKF(!r, "%d", r);
	return !r;
}

static void down(void)
{
	wlan_down(W);
	shim_pci_driver_rtw89_8852ce_driver->remove(&P);
	shim_devres_release(&P.dev);
	shim_stop();
	fw_stop();
	if (osal_live > live0)
		user_mem_mark(1);
	if (osal_dma_live > dma0)
		user_dma_left(osal_dma_live - dma0);
	CHECKF(osal_live == live0, "%ld blocks left over", osal_live - live0);
	CHECKF(osal_dma_live == dma0, "%ld DMA blocks left over", osal_dma_live - dma0);
	CHECKF(!osal_warnings, "%ld warnings\n%.3000s", osal_warnings, osal_logbuf);
	CHECKF(!fw.tx_bad && !mock.fw_bad && !mock.unknown_dma,
	       "card: %d bad frames, %d bad commands, %d unknown addresses\n%.2000s", fw.tx_bad,
	       mock.fw_bad, mock.unknown_dma, osal_logbuf);
}

static bool scan(const char *hid)
{
	int n = scans;
	int r = wlan_scan(W, (const u8 *)hid, hid ? strlen(hid) : 0, true);
	CHECKF(!r, "%d", r);
	bool ok = UNTIL(scans > n, 8000);
	CHECK(ok && !aborted);
	return ok;
}

struct look {
	const char *ssid;
	int n;
	struct wlan_net net;
};

static void lookf(void *a, const struct wlan_net *n)
{
	struct look *l = a;
	if (n->ssid_len == strlen(l->ssid) && !memcmp(n->ssid, l->ssid, n->ssid_len)) {
		l->net = *n;
		l->n++;
	}
}

static struct wlan_net look(const char *s, int *n)
{
	struct look l = {s};
	wlan_networks(W, lookf, &l);
	*n = l.n;
	return l.net;
}

static int join(const char *ssid, const char *psk, const u8 *bssid)
{
	struct wlan_join j = {.ssid_len = strlen(ssid)};
	memcpy(j.ssid, ssid, j.ssid_len);
	if (psk) {
		j.has_pmk = true;
		wpa_psk(psk, strlen(psk), j.ssid, j.ssid_len, j.pmk);
	}
	if (bssid) {
		j.has_bssid = true;
		memcpy(j.bssid, bssid, 6);
	}
	gone = 0;
	why = 0;
	return wlan_connect(W, &j);
}

static struct sk_buff *frame(const u8 *dst, u16 type, u32 n, u8 fill)
{
	int keep = __atomic_exchange_n(&osal_fail_after, -1, __ATOMIC_SEQ_CST);
	struct sk_buff *s = alloc_skb(n + 14, 0);
	if (keep >= 0)
		osal_fail_after = keep;
	u8 *p = skb_put(s, n + 14);
	memcpy(p, dst, 6);
	memcpy(p + 6, W->mac, 6);
	put_unaligned_be16(type, p + 12);
	memset(p + 14, fill, n);
	return s;
}

static const u8 far_[6] = {2, 9, 9, 9, 9, 9}, all[6] = {255, 255, 255, 255, 255, 255};

static void both_ways(struct air_ap *a, const char *what)
{
	u8 d[1500];
	for (int i = 0; i < 1500; i++)
		d[i] = i * 13;
	static const u32 len[] = {1, 46, 100, 576, 1500};
	for (int i = 0; i < 5; i++) {
		int n = a->rx_data;
		int r = wlan_send(W, frame(far_, i ? 0x86dd : 0x0806, len[i], 0x30 + i));
		CHECK(!r);
		CHECKF(UNTIL(a->rx_data > n, 500), "%s: frame of %u did not arrive\n%.1500s", what,
		       len[i], osal_logbuf);
		CHECK(a->last_len == len[i] + 14 && !memcmp(a->last, far_, 6) &&
		      !memcmp(a->last + 6, W->mac, 6) && a->last[14 + len[i] - 1] == 0x30 + i);
		n = rxn;
		mock_lock();
		air_data(a, i & 1 ? all : W->mac, far_, 0x0800, d, len[i]);
		mock_unlock();
		CHECKF(UNTIL(rxn > n, 500), "%s: nothing came, bad %ld, replay %ld, plain %ld",
		       what, W->rx_bad, W->rx_replay, W->rx_plain);
		CHECK(lastn == len[i] + 14 && !memcmp(last + 14, d, len[i]) &&
		      !memcmp(last + 6, far_, 6) && last[12] == 8);
	}
}

/* ---- damaged frames ---- */
static u32 R1;

static u32 rnd(u32 n)
{
	R1 = R1 * 1664525 + 1013904223;
	return (R1 >> 8) % n;
}

/* straight into the station layer, with the frame's last byte at the end of its memory, so that the
 * address sanitizer sees every byte read too far */
static int into_freq = 5180, into_band = NL80211_BAND_5GHZ;

static void into(const u8 *f, u32 n, bool dec)
{
	struct sk_buff *s = alloc_skb(n + 4, 0);
	skb_reserve(s, s->end - s->head - n - 4);
	memcpy(skb_put(s, n), f, n);
	memset(skb_put(s, 4), 0, 4);
	struct ieee80211_rx_status *r = IEEE80211_SKB_RXCB(s);
	memset(r, 0, sizeof(*r));
	r->freq = into_freq;
	r->band = into_band;
	r->signal = -40;
	if (dec)
		r->flag = RX_FLAG_DECRYPTED;
	ieee80211_rx_napi(&W->hw, NULL, s, NULL);
}

static u32 damage(u8 *f, u32 n, u32 from)
{
	switch (rnd(6)) {
	case 0:
		return rnd(n + 1); /* cut off */
	case 1:
		for (int k = 1 + rnd(4); k--;)
			f[from + rnd(n - from)] = rnd(256);
		return n;
	case 2: {
		u32 p = from + 12;
		int k = rnd(12);
		while (k-- && p + 2 < n && p + 2 + f[p + 1] < n)
			p += 2 + f[p + 1];
		if (p + 1 < n)
			f[p + 1] = rnd(256);
		return n;
	} /* the length of an element */
	case 3: {
		u32 p = from + 12;
		int k = rnd(12);
		while (k-- && p + 2 < n && p + 2 + f[p + 1] < n)
			p += 2 + f[p + 1];
		if (p < n)
			f[p] = rnd(256);
		return n;
	} /* its kind */
	case 4:
		f[n - 1 - rnd(n - from)] ^= 1 << rnd(8);
		return n;
	default:
		for (u32 i = from; i < n; i++)
			if (!rnd(8))
				f[i] = rnd(256);
		return n - rnd(8);
	}
}

static void t_damaged(struct air_ap *a)
{
	u8 f[2600], g[2600];
	u32 n, m;
	long ok = W->rx_ok;
	int g0 = gone;
	int before = rxn, moves = 0;
	R1 = 4711;
	for (int i = 0; i < 30000;
	     i++) { /* beacons and answers of our own and of other access points */
		n = air_beacon(a, f, i & 1);
		if (i & 2)
			f[10] = f[16] = 0x12, f[21] = f[15] = rnd(255);
		m = damage(f, n, rnd(4) ? 24 : 0);
		if (((f[0] & 0xfc) == 0xc0 || (f[0] & 0xfc) == 0xa0))
			f[0] = 0x80;
		if (m > 36 && !memcmp(f + 16, W->bssid, 6)) {
			struct wlan_elems e;
			wlan_elems(f + 36, m - 36, &e);
			if (e.csa.d || e.ecsa.d) {
				moves++;
				continue;
			}
		} /* a believable "I move": t_mend has that */
		into(f, m, false);
		if (i % 500 == 0)
			osal_sleep_us(100);
	}
	CHECK(st == WLAN_RUN && gone == g0 && W->nbss <= WBSS_MAX && moves < 300);
	wlan_networks(W, NULL, NULL);
	/* a beacon that the driver hands over with the frequency of the next channel of a scan, in
	 * another band */
	scan_flush(W);
	n = air_beacon(a, f, false);
	into_freq = 7095;
	into_band = NL80211_BAND_6GHZ;
	into(f, n, false);
	CHECK(wlan_networks(W, NULL, NULL) == 0);
	into_freq = 2412;
	into_band = NL80211_BAND_2GHZ;
	into(f, n, false);
	CHECK(wlan_networks(W, NULL, NULL) == 0);
	into_freq = 5200;
	into_band = NL80211_BAND_5GHZ;
	into(f, n, false);
	{
		int k;
		struct wlan_net x = look("Home", &k);
		CHECK(k == 1 && x.freq == 5180);
	}
	into_freq = 5180;
	/* data: the door only lets whole, protected, fresh frames to us through */
	static const u8 msdu[] = {2,  0x11, 0x22, 0x33, 0x44, 0x55, 2,    9,    9, 9, 9, 9, 0,
				  12, 0xaa, 0xaa, 3,    0,    0,    0,    8,    0, 1, 2, 3, 4,
				  0,  0,    2,    0x11, 0x22, 0x33, 0x44, 0x55, 2, 9, 9, 9, 9,
				  9,  0,    10,   0xaa, 0xaa, 3,    0,    0,    0, 8, 0, 5, 6};
	for (int i = 0; i < 30000; i++) {
		u64 pn = W->ptk->pn[0] + 1;
		u32 h = 26;
		put_unaligned_le16(0x4288, f);
		put_unaligned_le16(0, f + 2);
		memcpy(f + 4, W->mac, 6);
		memcpy(f + 10, a->bssid, 6);
		memcpy(f + 16, far_, 6);
		put_unaligned_le16((i & 0xfff) << 4, f + 22);
		f[24] = i & 1 ? 0x80 : 0;
		f[25] = 0;
		f[h] = pn;
		f[h + 1] = pn >> 8;
		f[h + 2] = 0;
		f[h + 3] = 0x20;
		f[h + 4] = pn >> 16;
		f[h + 5] = pn >> 24;
		f[h + 6] = pn >> 32;
		f[h + 7] = pn >> 40;
		h += 8;
		if (i & 1) {
			memcpy(f + h, msdu, sizeof(msdu));
			h += sizeof(msdu);
		} else {
			memcpy(f + h, "\xaa\xaa\x03\0\0\0\x08\0abcdefgh", 16);
			h += 16;
		}
		memset(f + h, 7, 8);
		h += 8;
		if (i < 2) {
			int b = rxn;
			into(f, h, true);
			CHECKF(rxn - b == 1 + i, "%d: %d", i, rxn - b);
			b = rxn;
			into(f, h, true);
			CHECK(rxn == b);
			f[1] &= ~0x40;
			into(f, h, false);
			CHECK(rxn == b);
			f[1] |= 0x40;
			into(f, h, false);
			CHECK(rxn == b);
			continue;
		}
		m = damage(f, h, 0);
		if ((f[0] & 0xfc) == 0xc0 || (f[0] & 0xfc) == 0xa0)
			continue;
		into(f, m, rnd(4));
		if (i % 500 == 0)
			osal_sleep_us(100);
	}
	CHECK(st == WLAN_RUN && gone == g0);
	CHECKF(W->rx_ok > ok && rxn - before < 45000, "%d", rxn - before);
	/* a key frame of anybody */
	for (int i = 0; i < 3000; i++) {
		n = 24;
		put_unaligned_le16(0x0208, f);
		memcpy(f + 4, W->mac, 6);
		memcpy(f + 10, a->bssid, 6);
		memcpy(f + 16, a->bssid, 6);
		f[22] = i << 4;
		f[23] = i >> 4;
		memcpy(f + 24, "\xaa\xaa\x03\0\0\0\x88\x8e", 8);
		m = ap_msg1(&a->k, f + 32);
		m = 32 + damage(f + 32, m, 0);
		into(f, m, false);
		if (i % 20 == 0)
			osal_sleep_us(1000);
	}
	CHECK(st == WLAN_RUN && gone == g0);
	/* management frames for us, damaged; what sends us away is let out */
	for (int i = 0; i < 5000; i++) {
		n = air_hdr(a, f, i & 1 ? 0xd0 : i & 2 ? 0xb0 : 0x10, W->mac);
		for (int k = 0; k < 40; k++)
			f[n++] = rnd(256);
		if (i & 1) {
			f[24] = 3;
			f[25] = rnd(3);
		}
		m = i % 3 ? n - rnd(40) : n;
		into(f, m, false);
		if (i % 20 == 0)
			osal_sleep_us(1000);
	}
	CHECK(st == WLAN_RUN && gone == g0);
	/* the same through the card and the driver: short frames, wrong lengths in the descriptor,
	 * noise in the ring */
	for (int i = 0; i < 3000; i++) {
		struct fw_rx r = {.rate = rnd(12),
				  .dec = rnd(2),
				  .crc_err = !rnd(10),
				  .icv_err = !rnd(10),
				  .no_ppdu = !rnd(4),
				  .say_len = rnd(5) ? 0 : 1 + rnd(3000)};
		mock_lock();
		if (rnd(2))
			n = air_beacon(a, f, rnd(2));
		else {
			n = air_hdr(a, f, 0x0208, W->mac);
			memset(f + n, 9, 60);
			n += 60;
		}
		memcpy(g, f, n);
		m = damage(g, n, rnd(2) ? 24 : 0);
		if ((g[0] & 0xfc) == 0xc0 || (g[0] & 0xfc) == 0xa0)
			g[0] = 0x80;
		fw_rx_frame(g, m, &r);
		mock_unlock();
		if (i % 30 == 0)
			osal_sleep_us(2000);
	}
	/* every short length of every kind of frame, cut off exactly */
	for (int k = 0; k < 6; k++)
		for (int i = 0; i < 160; i++) {
			static const u8 kind[] = {0x80, 0x50, 0xb0, 0x10, 0xd0, 0x08};
			struct fw_rx r = {.rate = 4};
			mock_lock();
			n = air_beacon(a, f, true);
			f[0] = kind[k];
			if (k > 1)
				f[4] = 2, f[5] = 0x77;
			if (k == 5)
				f[1] = 2;
			fw_rx_frame(f, i, &r);
			mock_unlock();
			if (i % 30 == 0)
				osal_sleep_us(2000);
		}
	osal_sleep_us(50000);
	CHECK(gone == g0 && st == WLAN_RUN);
	a->txpn = 0;
	a->grppn = 9;
	for (int i = 0; i < 17; i++) {
		W->ptk->pn[i] = 0;
		for (int k = 0; k < 4; k++)
			if (W->gtk[k])
				W->gtk[k]->pn[i] = 9;
	} /* the damaged numbers were taken for good: here nothing was encrypted */
}

/* ---- memory runs out; many rounds ---- */
/* start, scan, join, data, with one request for memory refused: whatever fails, nothing crashes or
 * is left over, and the next attempt works */
static int oom_wpa3;

static int oom_join(void)
{
	struct wlan_join p = {.ssid_len = 4};
	if (!oom_wpa3)
		return join("Home", "correct horse", NULL);
	memcpy(p.ssid, "Home", 4);
	p.pw_len = 13;
	memcpy(p.pw, "correct horse", 13);
	gone = 0;
	why = 0;
	return wlan_connect(W, &p);
}

static int oom_round(int n)
{
	static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
	int left;
	live0 = osal_live;
	dma0 = osal_dma_live;
	user_mem_mark(0);
	mock_reset();
	air_reset();
	shim_start();
	fw_start();
	memset(&P, 0, sizeof(P));
	P.vendor = 0x10ec;
	P.device = 0xc852;
	user_log_clear();
	st = WLAN_DOWN;
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
	if (oom_wpa3) {
		air_sec(a, SEC_SAE, oom_wpa3 == 1);
		a->ax = 1;
		struct air_ap *c = air_add("Guest", "correct horse", 36, 1, AKM_SAE);
		air_sec(c, SEC_SAE, true);
		air_child(a, c, 1);
		a->tells = c;
	}
	int r = shim_pci_driver_rtw89_8852ce_driver->probe(
		&P, shim_pci_driver_rtw89_8852ce_driver->id_table);
	CHECK(!r);
	W = hw_to_wlan((struct ieee80211_hw *)pci_get_drvdata(&P));
	osal_fail_after = n;
	r = wlan_up(W, &ev);
	int up1 = r, sc = 0, j = 0;
	if (!r) {
		int k = scans;
		sc = wlan_scan(W, NULL, 0, false);
		if (!sc)
			CHECKF(UNTIL(scans > k, 25000), "request %d: the scan never ended", n);
		j = oom_join();
		if (!j) {
			bool ok = UNTIL(st == WLAN_RUN || gone, 12000);
			CHECKF(ok, "request %d: neither joined nor given up, state %d", n, st);
			if (st == WLAN_RUN)
				for (int i = 0; i < 4; i++) {
					wlan_send(W, frame(far_, 0x86dd, 100, i));
					u8 d[60] = {0};
					mock_lock();
					if (a->ptk_on)
						air_data(a, W->mac, far_, 0x800, d, 60);
					mock_unlock();
					if (oom_wpa3 && a->ptk_on && i == 1) {
						air_rekey(a);
						air_query(a);
						air_forge(a, 7, false);
						W->sq_last = 0;
					}
					osal_sleep_us(500);
				}
		}
	}
	left = osal_fail_after;
	osal_fail_after = -1;
	if (up1) {
		r = wlan_up(W, &ev);
		CHECKF(!r, "request %d: the second start gives %d\n%.1500s", n, r, osal_logbuf);
	}
	if (!r) {
		if (st != WLAN_RUN) {
			int k = scans;
			CHECKF(!wlan_scan(W, NULL, 0, false) && UNTIL(scans > k, 25000),
			       "request %d", n);
			j = oom_join();
			CHECKF(!j && UNTIL(st == WLAN_RUN && a->ptk_on, 6000),
			       "request %d: join %d, state %d why %d\n%.1500s", n, j, st, why,
			       osal_logbuf);
		}
		UNTIL(a->ptk_on, 500);
		osal_sleep_us(20000);
		if (st == WLAN_RUN) {
			int c = a->rx_data;
			CHECKF(!wlan_send(W, frame(far_, 0x86dd, 77, 5)) &&
				       UNTIL(a->rx_data > c, 500),
			       "request %d: no data\n%.1500s", n, osal_logbuf);
		}
	}
	if (fw.tx_bad && (strstr(osal_logbuf, "key not in use") ||
			  (oom_wpa3 && (strstr(osal_logbuf, "without reason") ||
					strstr(osal_logbuf, "protected 0, by the card 0")))))
		fw.tx_bad = osal_warnings =
			0; /* message 4 could not be sent; the access point asks again */
	down();
	return left;
}

void t_oom(int from, int step, int wpa3)
{
	oom_wpa3 = wpa3;
	int n = from;
	while (oom_round(n) < 0)
		n += step;
	printf("memory failure from start to data: tried up to request %d, every %d.\n", n, step);
	CHECK(n > 100);
	oom_wpa3 = 0;
}

void t_rounds(int n)
{
	for (int i = 0; i < n; i++) {
		if (!up())
			return;
		struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK),
			      *b = air_add("open", NULL, 6, 0, 0);
		if (i % 4 != 3) {
			if (i & 1)
				scan(NULL);
			else {
				wlan_scan(W, NULL, 0, true);
				osal_sleep_us(i * 700 % 40000);
			}
		} /* sometimes in the middle of a scan or of a join */
		if (i & 1 && i % 4 != 3) {
			CHECK(join("Home", "correct horse", NULL) == 0);
			if (i % 8 == 1) {
				CHECK(UNTIL(st == WLAN_RUN && a->ptk_on, 3000));
				both_ways(a, "round");
				wlan_down(W);
				CHECK(st == WLAN_DOWN);
				static const struct wlan_events ev = {NULL, ev_scan, ev_state,
								      ev_rx};
				CHECK(!wlan_up(W, &ev));
				scan(NULL);
				CHECK(join("open", NULL, NULL) == 0 && UNTIL(st == WLAN_RUN, 3000));
				both_ways(b, "second start");
			} else
				osal_sleep_us(i * 300 % 9000);
		}
		down();
	}
}

/* ---- cards that are programmed differently: each goes the whole way ---- */
void t_variants(int only)
{
	static const struct {
		const char *what;
		struct mock_efuse e;
		int refuse;
	} v[] = {{"worldwide 00", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 1}},
		 {"country not programmed (ff ff)",
		  {"\xff\xff", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 2}},
		 {"country zero", {"\0\0", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 3}},
		 {"country nobody knows", {"Q?", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 4}},
		 {"DE, nothing on the bus", {"DE", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 5}},
		 {"US", {"US", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 5}},
		 {"IN", {"IN", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 5}},
		 {"JP", {"JP", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 5}},
		 {"KR", {"KR", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 5}},
		 {"CN", {"CN", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 5}},
		 {"rfe 0", {"00", 0, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 2", {"00", 2, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 3", {"00", 3, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 4", {"00", 4, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 5", {"00", 5, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 21", {"00", 21, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 40", {"00", 40, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 41", {"00", 41, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 50", {"00", 50, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"rfe 255", {"00", 255, 0xff, 1, 0, 0, 1, 2, 2, 2, 2, 6}},
		 {"not calibrated", {"00", 1, 0xff, 0, 0, 0, 1, 2, 2, 2, 2, 7}},
		 {"chip version 0", {"00", 1, 0x3c, 1, 0, 0, 0, 2, 2, 2, 2, 7}},
		 {"chip version 2", {"00", 1, 0x3c, 1, 0, 0, 2, 2, 2, 2, 2, 7}},
		 {"one antenna", {"00", 1, 0x3c, 1, 0, 0, 1, 1, 1, 1, 1, 8}},
		 {"firmware says nothing about antennas",
		  {"00", 1, 0x3c, 1, 0, 0, 1, 0, 0, 0, 0, 8}},
		 {"one antenna to send", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 1, 2, 1, 8}},
		 {"nonsense about antennas", {"00", 1, 0x3c, 1, 0, 0, 1, 7, 7, 15, 15, 8}},
		 {"second efuse in use", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 10, 1}},
		 {"second efuse without an end", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 10, 2}},
		 {"second efuse points outside", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 10, 3}},
		 {"power saving on the bus", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 7, 0}},
		 {"only ASPM L1", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 1, 0}},
		 {"only clock request", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 2, 0}},
		 {"slow bus", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 8, 0}},
		 {"slow bus, power saving", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 15, 0}},
		 {"receiver already adjusted",
		  {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 16, 0}},
		 {"adjusted, power saving", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 23, 0}},
		 {"Bluetooth on", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 0, 0x3}},
		 {"Bluetooth busy", {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 7, 0x7ff}},
		 {"Bluetooth says everything",
		  {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 0, 0x7fffffff}},
		 {"Bluetooth says all ones",
		  {"00", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 15, 0, 0, 0xffffffff}},
		 {"autoload failed", {"00", 1, 0x3c, 1, 0, 1, 1, 2, 2, 2, 2, 9}, 1},
		 {"efuse empty", {"00", 1, 0x3c, 1, 1, 0, 1, 2, 2, 2, 2, 9}, 1},
		 {"efuse without an end", {"00", 1, 0x3c, 1, 3, 0, 1, 2, 2, 2, 2, 9}, 1},
		 {"noise 1", {"00", 1, 0x3c, 1, 2, 0, 1, 2, 2, 2, 2, 11}, 1},
		 {"noise 2", {"00", 1, 0x3c, 1, 2, 0, 1, 2, 2, 2, 2, 12}, 1},
		 {"noise 3", {"00", 1, 0x3c, 1, 2, 0, 1, 2, 2, 2, 2, 13}, 1},
		 {"noise 4", {"00", 1, 0x3c, 1, 2, 0, 1, 2, 2, 2, 2, 14}, 1}};
	const struct mock_efuse was = mock_ef;
	for (unsigned i = 0; i < ARRAY_SIZE(v); i++) {
		if (only >= 0 && only != i)
			continue;
		static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
		mock_ef = v[i].e;
		printf("card: %s\n", v[i].what);
		live0 = osal_live;
		dma0 = osal_dma_live;
		user_mem_mark(0);
		mock_reset();
		air_reset();
		shim_start();
		fw_start();
		memset(&P, 0, sizeof(P));
		P.vendor = 0x10ec;
		P.device = 0xc852;
		user_log_clear();
		struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK),
			      *b = air_add("open", NULL, 6, 0, 0);
		int r = shim_pci_driver_rtw89_8852ce_driver->probe(
			&P, shim_pci_driver_rtw89_8852ce_driver->id_table);
		if (r) {
			printf("  refused: %d\n", r);
			CHECKF(v[i].refuse && r < 0, "%s: %d\n%.1500s", v[i].what, r, osal_logbuf);
			shim_devres_release(&P.dev);
			shim_stop();
			fw_stop();
			CHECKF(osal_live == live0 && osal_dma_live == dma0, "%s: %ld, %ld left",
			       v[i].what, osal_live - live0, osal_dma_live - dma0);
			CHECK(!user_enabled && !user_master);
			continue;
		}
		W = hw_to_wlan((struct ieee80211_hw *)pci_get_drvdata(&P));
		struct rtw89_dev *d = W->hw.priv;
		CHECK(d->regulatory.regd);
		r = wlan_up(W, &ev);
		CHECKF(!r, "%s: %d\n%.1500s", v[i].what, r, osal_logbuf);
		UNTIL(!memcmp(d->regulatory.regd->alpha2, v[i].e.country, 2), 50);
		osal_sleep_us(3000);
		if (!r) {
			printf("  rfe %d, country %.2s, 6 GHz %s, %d/%d streams\n",
			       d->efuse.rfe_type, d->regulatory.regd->alpha2,
			       W->hw.wiphy->bands[NL80211_BAND_6GHZ]
				       ? W->hw.wiphy->bands[NL80211_BAND_6GHZ]->channels[1].flags &
							 IEEE80211_CHAN_DISABLED
						 ? "blocked"
						 : "yes"
				       : "no",
			       d->hal.tx_nss, d->hal.rx_nss);
			scan(NULL);
			CHECKF(join("Home", "correct horse", NULL) == 0 &&
				       UNTIL(st == WLAN_RUN && a->ptk_on, 3000),
			       "%s: state %d why %d\n%.1500s", v[i].what, st, why, osal_logbuf);
			if (st == WLAN_RUN)
				both_ways(a, v[i].what);
			CHECKF(join("open", NULL, NULL) == 0 && UNTIL(st == WLAN_RUN, 3000),
			       "%s\n%.1500s", v[i].what, osal_logbuf);
			if (st == WLAN_RUN)
				both_ways(b, v[i].what);
		}
		down();
	}
	/* a card without a country: the access point's counts while it is connected; 6 GHz is off
	 * until then */
	if (only < 0) {
		static const u8 us[] = {7, 6, 'U', 'S', ' ', 36, 8, 20},
				zz[] = {7, 6, 0xff, 1, ' ', 36, 8, 20};
		mock_ef = v[0].e;
		if (!up())
			return;
		struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK),
			      *b = air_add("odd", NULL, 40, 1, 0);
		memcpy(a->pad_ie, us, 8);
		a->pad_len = 8;
		memcpy(b->pad_ie, zz, 8);
		b->pad_len = 8;
		struct rtw89_dev *d = W->hw.priv;
		struct ieee80211_channel *c = &W->hw.wiphy->bands[NL80211_BAND_6GHZ]->channels[1];
		CHECK(!memcmp(d->regulatory.regd->alpha2, "00", 2) &&
		      c->flags & IEEE80211_CHAN_DISABLED);
		scan(NULL);
		CHECK(!join("Home", "correct horse", NULL) &&
		      UNTIL(st == WLAN_RUN && a->ptk_on, 3000));
		CHECKF(UNTIL(!memcmp(d->regulatory.regd->alpha2, "US", 2) &&
				     !(c->flags & IEEE80211_CHAN_DISABLED),
			     500),
		       "%.2s %x", d->regulatory.regd->alpha2, c->flags);
		CHECK(c->flags & IEEE80211_CHAN_NO_IR && c->max_power <= 20);
		both_ways(a, "with a country");
		scan(NULL);
		CHECK(!join("odd", NULL, NULL) && UNTIL(st == WLAN_RUN, 3000));
		osal_sleep_us(20000);
		CHECKF(!memcmp(d->regulatory.regd->alpha2, "00", 2) &&
			       c->flags & IEEE80211_CHAN_DISABLED,
		       "%.2s %x", d->regulatory.regd->alpha2, c->flags);
		down();
	}
	mock_ef = was;
}

/* ---- nonsense from the card itself: ring entries, release reports, firmware messages. Nothing may
 * be read or written outside, and after a new start all is well ---- */
void t_nonsense(int only)
{
	static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
	static u8 f[3000];
	if (!up())
		return;
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
	scan(NULL);
	CHECK(!join("Home", "correct horse", NULL) && UNTIL(st == WLAN_RUN && a->ptk_on, 3000));
	R1 = 815;
	if (only != 2)
		for (int i = 0; i < 30000; i++) { /* the entry's own head: length, first, last;
						     behind it a descriptor and data */
			u32 n = rnd(4) ? 4 + rnd(120) : 4 + rnd(2500);
			for (u32 k = 4; k < n; k++)
				f[k] = rnd(256);
			u32 h = (rnd(20) ? 3u << 14 : rnd(4) << 14) | (rnd(6) ? n : rnd(16384));
			put_unaligned_le32(h, f);
			if (n >= 8 && rnd(3)) {
				u32 d = get_unaligned_le32(f + 4);
				d = (d & ~0x3fff) | (rnd(5) ? (n > 40 ? n - 40 : 0) : d & 0x3fff);
				d = (d & ~(0xfu << 24)) | (rnd(4) ? 0 : rnd(11)) << 24;
				put_unaligned_le32(d, f + 4);
			}
			mock_lock();
			if (i % 5)
				fw_raw(f, n, false);
			else {
				if (n > 60)
					n = 60,
					put_unaligned_le32(
						(h & ~0x3fff) | (rnd(6) ? n : rnd(16384)), f);
				fw_raw(f, n, true);
			}
			mock_unlock();
			if (i % 8 == 0)
				wlan_send(W, frame(far_, 0x86dd, 100, i));
			if (i % 40 == 0)
				osal_sleep_us(1000);
		}
	osal_sleep_us(100000);
	if (only != 2) {
		u32 ix = *mock_reg(R_AX_RXQ_RXBD_IDX_V1), rx = *mock_reg(R_AX_RPQ_RXBD_IDX_V1);
		printf("ring positions %08x %08x, %ld bad, %ld good frames, %d lost, state %d\n",
		       ix, rx, W->rx_bad, W->rx_ok, fw.rx_lost, st);
	}
	wlan_down(W);
	{
		int e = wlan_up(W, &ev);
		CHECKF(!e, "%d\n%.1500s", e, osal_logbuf);
	}
	air_reset();
	a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
	scan(NULL);
	CHECK(!join("Home", "correct horse", NULL) && UNTIL(st == WLAN_RUN && a->ptk_on, 3000));
	both_ways(a, "after nonsense in the rings");
	if (only != 1)
		for (int cat = 1; cat < 3; cat++)
			for (int c = 0; c < 64; c++)
				for (int fn = 0; fn < 40; fn++)
					for (int k = 0; k < 3; k++) {
						if (cat == 1 && c > 16 && c < 60)
							continue;
						u32 n = k == 0   ? rnd(8)
							: k == 1 ? rnd(80)
								 : rnd(600);
						for (u32 x = 0; x < n; x++)
							f[x] = k == 1 && fn & 1 ? rnd(3) : rnd(256);
						mock_lock();
						fw_c2h_raw(cat, c, fn, f, n,
							   rnd(6) ? n + 8 : rnd(700));
						mock_unlock();
						if (fn % 8 == 0)
							osal_sleep_us(500);
					}
	osal_sleep_us(200000);
	wlan_down(W);
	{
		int e = wlan_up(W, &ev);
		CHECKF(!e, "%d\n%.1500s", e, osal_logbuf);
	}
	air_reset();
	a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
	scan(NULL);
	CHECK(!join("Home", "correct horse", NULL) && UNTIL(st == WLAN_RUN && a->ptk_on, 3000));
	both_ways(a, "after nonsense from the firmware");
	if (osal_warnings)
		printf("%ld warnings of the driver about it (fine)\n", osal_warnings);
	osal_warnings = 0;
	fw.tx_bad = 0;
	mock.fw_bad = 0;
	mock.unknown_dma = 0; /* a release report that was never true frees packets too early */
	down();
}

/* ---- a driver before us was cut off at any point (crash, power switch, failed switching off): the
 * card is still in that state when the next one starts ---- */
static int probe_only(void)
{
	live0 = osal_live;
	dma0 = osal_dma_live;
	user_mem_mark(0);
	shim_start();
	fw_start();
	memset(&P, 0, sizeof(P));
	P.vendor = 0x10ec;
	P.device = 0xc852;
	user_log_clear();
	return shim_pci_driver_rtw89_8852ce_driver->probe(
		&P, shim_pci_driver_rtw89_8852ce_driver->id_table);
}

static void finish(int r)
{
	if (!r)
		shim_pci_driver_rtw89_8852ce_driver->remove(&P);
	shim_devres_release(&P.dev);
	shim_stop();
	fw_stop();
	if (osal_live > live0)
		user_mem_mark(1);
	if (osal_dma_live > dma0)
		user_dma_left(osal_dma_live - dma0);
	CHECKF(osal_live == live0 && osal_dma_live == dma0, "%ld, %ld left", osal_live - live0,
	       osal_dma_live - dma0);
}

static void next_start(const char *what, int n, int tries, bool all)
{
	int r = -1, i;
	for (i = 0; i < tries && r; i++) {
		mock_revive();
		r = probe_only();
		if (r && i + 1 < tries)
			finish(r);
	}
	CHECKF(!r && !mock.fw_bad && !mock.unknown_dma && !mock.was_on,
	       "%s %d: %d after %d attempts, bad %d, dma %d, switched on while on %d\n%.1500s",
	       what, n, r, i, mock.fw_bad, mock.unknown_dma, mock.was_on, osal_logbuf);
	if (!r && all) {
		static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
		struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
		W = hw_to_wlan((struct ieee80211_hw *)pci_get_drvdata(&P));
		r = wlan_up(W, &ev);
		CHECKF(!r, "%s %d: up %d", what, n, r);
		if (!r) {
			scan(NULL);
			CHECKF(!join("Home", "correct horse", NULL) &&
				       UNTIL(st == WLAN_RUN && a->ptk_on, 3000),
			       "%s %d: state %d", what, n, st);
			if (st == WLAN_RUN)
				both_ways(a, what);
		}
		r = 0;
	}
	if (!r || tries)
		finish(r);
	CHECKF(!mock.powered, "%s %d: left on", what, n);
}

void t_left(int step)
{
	int n, end, r;
	mock_reset();
	air_reset();
	r = probe_only();
	end = mock.writes;
	finish(r);
	end = mock.writes; /* so many writes has a start with switching off and removal */
	for (n = 1; n < end; n += step) {
		mock_reset();
		air_reset();
		mock.gone_write = n;
		r = probe_only();
		{
			u64 t = osal_ns();
			finish(r);
			next_start("cut off at write", n, 1, n % 11 == 0);
			printf("cut off at write %d: gives %d, then good; %llu ms\n", n, r,
			       (osal_ns() - t) / 1000000);
		}
	}
	/* the first hardware step's way (portable_probe): says so when the card stays on, and never
	 * opens the memory for it */
	{
		extern int portable_again;
		portable_again = 1;
		mock_reset();
		mock.no_off = 1;
		user_log_clear();
		shim_start();
		r = portable_probe(NULL);
		shim_stop();
		CHECKF(r == -EIO && mock.powered && !user_master && !user_enabled &&
			       strstr(osal_logbuf, "could not be switched off"),
		       "%d\n%.1500s", r, osal_logbuf);
		mock_revive();
		portable_again = 0;
		long w = mock.writes;
		user_log_clear();
		shim_start();
		CHECK(portable_probe(NULL) == -EBUSY && mock.writes == w &&
		      strstr(osal_logbuf, "left switched on"));
		portable_again = 1;
		CHECKF(portable_probe(NULL) == 0 && !mock.powered && !mock.fw_bad &&
			       strstr(osal_logbuf, "the card is on at the beginning") &&
			       strstr(osal_logbuf, "the card is off at the end"),
		       "%.1500s", osal_logbuf);
		shim_stop();
		portable_again = 0;
	}
	/* the same out of full work */
	for (n = 0; n < 12; n++) {
		if (!up())
			return;
		struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
		if (n % 3) {
			scan(NULL);
			CHECK(!join("Home", "correct horse", NULL));
			if (n % 3 == 2)
				UNTIL(st == WLAN_RUN && a->ptk_on, 3000);
		} else
			wlan_scan(W, NULL, 0, true);
		osal_sleep_us(n * 900);
		mock.dead = 1;
		osal_sleep_us(2000);
		air_reset();
		wlan_down(W);
		finish(0);
		next_start("cut off in full work", n, 1, true);
	}
	/* switching off fails: the link to the radio chip does not answer, or the power state
	 * machine; k = how many times */
	for (int k = 1; k < 4; k++) {
		mock_reset();
		air_reset();
		mock.no_off = k;
		r = probe_only();
		finish(r);
		CHECK(mock.powered);
		int left = mock.no_off;
		mock_revive();
		mock.no_off = left;
		r = probe_only();
		printf("switching off failed %d times: the next start gives %d\n", k, r);
		finish(r);
		next_start("after failed switching off", k, 2, true);
	}
	for (int k = 1; k < 12; k++) {
		mock_reset();
		air_reset();
		r = probe_only();
		CHECK(!r);
		mock.no_xtal = 0;
		finish(r);
		mock_revive();
		*mock_reg(R_AX_SYS_PW_CTRL) |= B_AX_EN_WLON;
		mock.powered = 1;
		mock.no_xtal = k;
		r = probe_only();
		finish(r);
		next_start("radio chip did not answer", k, 2, true);
	}
}

/* ---- block acknowledgement ---- */
static u32 sk_next, sk_bad, sk_n;

static void sink(struct air_ap *a, const u8 *d, u32 n)
{
	u32 x;
	if (n < 8)
		return;
	x = get_unaligned_le32(d);
	if (x != sk_next || get_unaligned_le32(d + n - 4) != ~x)
		sk_bad++;
	sk_next = x + 1;
	sk_n++;
}

static u32 rq_next, rq_n, rq_bad, rq_skipped;

static void ba_rx(void *a, struct sk_buff *s)
{
	if (s->len < 14 + 40 || s->data[12] != 8) {
		rxn++;
		kfree_skb(s);
		return;
	}
	u32 x = get_unaligned_le32(s->data + 14);
	if ((s32)(x - rq_next) < 0)
		rq_bad++;
	else
		rq_skipped += x - rq_next;
	rq_next = x + 1;
	rq_n++;
	kfree_skb(s);
}

static void flood(int count, unsigned len0)
{
	u32 num = sk_next;
	int no = 0;
	for (int i = 0; i < count && no < 50000;) {
		if (READ_ONCE(W->full)) {
			no++;
			osal_sleep_us(200);
			continue;
		}
		unsigned len = len0 ? len0 : 40 + rnd(1460);
		struct sk_buff *s = frame(far_, 0x88b5, len, 7);
		put_unaligned_le32(num, s->data + 14);
		put_unaligned_le32(~num, s->data + 14 + len - 4);
		if (!wlan_send(W, s))
			num++, i++;
	}
}

void t_ba(void)
{
	static const struct wlan_events ev = {NULL, ev_scan, ev_state, ba_rx};
	u8 d[1500];
	if (!up())
		return;
	wlan_down(W);
	CHECK(!wlan_up(W, &ev));
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
	a->sink = sink;
	scan(NULL);
	R1 = 99;
	memset(d, 3, sizeof(d));
#define JOINED                                                                                   \
	CHECK(!join("Home", "correct horse", NULL) && UNTIL(st == WLAN_RUN && a->ptk_on, 3000)); \
	osal_sleep_us(20000)
	JOINED;
	/* sending: everything arrives once and in its order; one agreement, frames marked as
	 * aggregated, several packets in a frame */
	sk_next = sk_bad = sk_n = 0;
	flood(8000, 0);
	CHECKF(UNTIL(sk_n == 8000, 5000), "%u of 8000, state %d", sk_n, W->btx[0].st);
	CHECKF(!sk_bad && !a->gaps, "%u in the wrong order, %d gaps", sk_bad, a->gaps);
	CHECKF(a->ba_asked == 1 && a->agg > 500 && a->amsdu > 500 && W->btx[0].st == 2,
	       "asked %d, aggregated %d, A-MSDU %d", a->ba_asked, a->agg, a->amsdu);
	printf("8000 packets: %d frames aggregated, %d of them with several packets\n", a->agg,
	       a->amsdu);
	/* the access point ends it, and agrees again */
	air_delba(a, false);
	CHECK(UNTIL(W->btx[0].st == 0, 500));
	sk_n = 0;
	flood(500, 500);
	CHECK(UNTIL(sk_n == 500, 3000) && !sk_bad);
	CHECKF(a->ba_asked == 2, "%d", a->ba_asked);
	/* it refuses, says nothing, agrees without A-MSDU: the packets go all the same */
	for (int m = 1; m < 4; m++) {
		wlan_leave(W);
		a->ba_mode = m;
		a->ba_on = 0;
		a->ba_asked = a->amsdu = a->agg = a->gaps = 0;
		JOINED;
		sk_n = sk_bad = 0;
		u64 t0 = osal_ns();
		for (int i = 0; i < 40; i++) {
			flood(100, 0);
			UNTIL(sk_n >= (u32)(100 * i + 100), 1500);
		}
		CHECKF(UNTIL(sk_n == 4000, 6000) && !sk_bad, "mode %d: %u, bad %u, %llu ms", m,
		       sk_n, sk_bad, (osal_ns() - t0) / 1000000);
		CHECKF(m == 3 ? a->ba_asked == 1 && a->agg > 100 && !a->amsdu
			      : a->ba_asked <= 5 && !a->agg,
		       "mode %d: asked %d, aggregated %d, A-MSDU %d", m, a->ba_asked, a->agg,
		       a->amsdu);
	}
	wlan_leave(W);
	a->ba_mode = 0;
	a->ba_on = 0;
	JOINED;
	/* receiving. Numbers near the end of their range, so that they begin again at 0 */
	u16 seq = 4000;
	u64 pn = 1000;
	u32 num = 0;
	air_addba(a, seq, 64, 0);
	CHECK(UNTIL(a->ba_rx_status == 38, 500) && !W->brx[0]);
	air_addba(a, seq, 300, 1);
	CHECK(UNTIL(a->ba_rx_status == 38, 500));
	air_addba(a, seq, 0, 1);
	CHECKF(UNTIL(a->ba_rx, 500) && a->ba_size == 64, "%d %d", a->ba_rx_status, a->ba_size);
	rq_next = rq_n = rq_bad = rq_skipped = 0;
#define MPDU(i, r)                                                            \
	do {                                                                  \
		int i_ = (i);                                                 \
		put_unaligned_le32(num + i_, d);                              \
		air_mpdu(a, seq + i_, pn + i_, d, 40 + (num + i_) % 1400, r); \
	} while (0)
	for (int round = 0; round < 60; round++) {
		int n = 1 + rnd(64), o[64];
		for (int i = 0; i < n; i++)
			o[i] = i;
		for (int i = n - 1; i > 0; i--) {
			int j = rnd(i + 1), x = o[i];
			o[i] = o[j];
			o[j] = x;
		}
		mock_lock();
		for (int i = 0; i < n; i++) {
			MPDU(o[i], false);
			if (!rnd(5))
				MPDU(o[rnd(i + 1)], true);
		}
		mock_unlock();
		seq = (seq + n) & 0xfff;
		pn += n;
		num += n;
		if (round % 2 == 0)
			UNTIL(rq_n == num, 1000);
	}
	CHECKF(UNTIL(rq_n == num, 1000), "%u of %u, lost in the ring %d\n%.5000s", rq_n, num,
	       fw.rx_lost, osal_logbuf);
	CHECKF(!rq_bad && !rq_skipped && !W->rx_replay, "wrong %u, skipped %u, replay %ld", rq_bad,
	       rq_skipped, W->rx_replay);
	printf("%u frames shuffled: %ld waited, %ld came late, %ld twice\n", num, W->rx_ordered,
	       W->rx_late, W->rx_dup);
	/* one is missing for good: the others wait 0.1 s, not longer */
	mock_lock();
	for (int i = 1; i < 10; i++)
		MPDU(i, false);
	mock_unlock();
	u64 t = osal_ns();
	osal_sleep_us(30000);
	CHECK(rq_n == num);
	CHECK(UNTIL(rq_n == num + 9, 500));
	t = (osal_ns() - t) / 1000000;
	CHECKF(t >= 85 && t < 250 && rq_skipped == 1 && !rq_bad, "%llu ms, %u skipped", t,
	       rq_skipped);
	MPDU(0, true);
	osal_sleep_us(20000);
	CHECK(!rq_bad && rq_n == num + 9);
	seq = (seq + 10) & 0xfff;
	pn += 10;
	num += 10;
	u32 base = rq_n;
	/* "give up what is before": at once. A jump of the window: what is behind it goes up */
	for (int i = 2; i < 6; i++)
		MPDU(i, false);
	air_bar(a, (seq + 2) & 0xfff);
	CHECK(UNTIL(rq_n == base + 4, 60));
	seq = (seq + 6) & 0xfff;
	pn += 6;
	num += 6;
	mock_lock();
	for (int i = 5; i < 8; i++)
		MPDU(i, false);
	MPDU(80, false);
	mock_unlock();
	CHECK(UNTIL(rq_n == base + 7, 60));
	CHECK(UNTIL(rq_n == base + 8, 500) && !rq_bad);
	seq = (seq + 81) & 0xfff;
	pn += 81;
	num += 81;
	/* an agreement in the middle of waiting frames ends or is replaced; leaving with frames
	 * waiting */
	for (int i = 3; i < 9; i++)
		MPDU(i, false);
	osal_sleep_us(5000);
	air_delba(a, true);
	CHECK(UNTIL(!W->brx[0], 500));
	seq = (seq + 9) & 0xfff;
	pn += 9;
	num += 9;
	base = rq_n;
	MPDU(0, false);
	CHECK(UNTIL(rq_n == base + 1, 500));
	seq = (seq + 1) & 0xfff;
	pn++;
	num++;
	air_addba(a, seq, 32, 1);
	CHECK(UNTIL(a->ba_rx, 500) && a->ba_size == 32);
	MPDU(1, false);
	osal_sleep_us(3000);
	air_addba(a, seq, 64, 1);
	CHECK(UNTIL(a->ba_rx, 500));
	MPDU(0, false);
	CHECK(UNTIL(rq_n == base + 2, 500));
	for (int i = 2; i < 20; i++)
		MPDU(i, false);
	osal_sleep_us(5000);
	wlan_leave(W);
	CHECK(!W->brx[0]);
	/* nonsense in these frames */
	a->ba_on = 0;
	JOINED;
	for (int i = 0; i < 4000; i++) {
		u8 f[64];
		mock_lock();
		u32 n = air_hdr(a, f, 0xd0, a->sta);
		for (int k = 0; k < 12; k++)
			f[n + k] = rnd(256);
		f[n] = 3;
		f[n + 1] = rnd(4);
		if (rnd(2))
			f[n + 3] &= 0x03, f[n + 5] = 0;
		air_send(a, f, n + 2 + rnd(11), false);
		mock_unlock();
		if (i % 7 == 0)
			air_bar(a, rnd(4096));
		if (i % 5 == 0) {
			put_unaligned_le32(rq_next + 1, d);
			air_mpdu(a, rnd(4096), pn += 1, d, 60, rnd(2));
		}
		if (i % 20 == 0)
			osal_sleep_us(1000);
	}
	osal_sleep_us(100000);
	CHECK(st == WLAN_RUN);
	fw.tx_bad = 0;
	down();
}

/* ---- new keys while connected, with traffic in both directions and frames waiting for their turn
 * ---- */
void t_rekey(void)
{
	static const struct wlan_events ev = {NULL, ev_scan, ev_state, ba_rx};
	u8 d[1500];
	if (!up())
		return;
	wlan_down(W);
	CHECK(!wlan_up(W, &ev));
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK);
	a->sink = sink;
	scan(NULL);
	R1 = 5;
	memset(d, 3, sizeof(d));
	JOINED;
	u16 seq = 100;
	u64 pn = 1ull << 33;
	u32 num = 0;
	rq_next = rq_n = rq_bad = rq_skipped = 0;
	air_addba(a, seq, 64, 1);
	CHECK(UNTIL(a->ba_rx, 500));
	for (int round = 0; round < 40; round++) {
		sk_next = sk_bad = sk_n = 0;
		flood(200, 300);
		mock_lock();
		MPDU(0, false);
		for (int i = 2; i < 12; i++)
			MPDU(i, false);
		a->qseq = seq + 12;
		a->txpn = pn + 12;
		mock_unlock();
		osal_sleep_us(round % 4 * 1000); /* number 1 is lost: ten frames wait in the
						    station, under the old key */
		if (round % 5 == 4) {
			air_rekey(a);
			CHECK(UNTIL(a->m_stage == 5, 1000));
		} else {
			u8 old[16];
			memcpy(old, a->tk, 16);
			air_rekey_pair(a);
			flood(200, 300);
			CHECKF(UNTIL(a->m_stage == 5 && memcmp(old, a->tk, 16), 1500),
			       "round %d: stage %d try %d, state %d why %d code %u, dropped "
			       "%d\n%.3500s",
			       round, a->m_stage, a->m_try, st, why, code, a->dropped, osal_logbuf);
			if (st != WLAN_RUN)
				break;
		}
		osal_sleep_us(150000);
		num += 12;
		seq = a->qseq & 0xfff;
		pn = a->txpn + 1;
		u32 base = rq_n;
		for (int k = 0; k < 3; k++) {
			mock_lock();
			for (int i = 0; i < 20; i++)
				MPDU(i, false);
			mock_unlock();
			seq = (seq + 20) & 0xfff;
			pn += 20;
			num += 20;
			osal_sleep_us(3000);
		}
		CHECKF(UNTIL(rq_n - base >= 60, 300),
		       "round %d: %u of 60 came after the new key; replay %ld bad %ld", round,
		       rq_n - base, W->rx_replay, W->rx_bad);
		sk_next = sk_bad = sk_n = 0;
		flood(100, 300);
		CHECKF(UNTIL(sk_n >= 100, 2000), "round %d: %u of 100 went out", round, sk_n);
		CHECKF(st == WLAN_RUN && !fw.tx_bad, "state %d, bad %d\n%.1500s", st, fw.tx_bad,
		       osal_logbuf);
		if (t_bad > 8)
			break;
	}
	printf("40 new keys under load: %d frames came after one with a higher number from another "
	       "class, %ld waiting ones dropped with the old key\n",
	       a->overtook, W->rx_oldkey);
	down();
}

static bool zero(const void *p, size_t n)
{
	const u8 *b = p;
	while (n--)
		if (*b++)
			return false;
	return true;
}

/* ---- WPA3-Personal, protected management frames ---- */
static struct wlan_join pw_join(const char *ssid, const char *pw, bool pmk, bool only)
{
	struct wlan_join j = {.ssid_len = strlen(ssid), .pw_len = strlen(pw), .sae_only = only};
	memcpy(j.ssid, ssid, j.ssid_len);
	memcpy(j.pw, pw, j.pw_len);
	if (pmk) {
		j.has_pmk = true;
		wpa_psk(pw, strlen(pw), j.ssid, j.ssid_len, j.pmk);
	}
	return j;
}

static int joinw(const char *ssid, const char *pw, bool pmk, bool only)
{
	struct wlan_join j = pw_join(ssid, pw, pmk, only);
	wlan_leave(W);
	gone = 0;
	why = 0;
	return wlan_connect(W, &j);
}

#define GOOD(a, what)                                                                             \
	do {                                                                                      \
		CHECKF(UNTIL(st == WLAN_RUN && (a)->ptk_on, 9000),                                \
		       "%s: state %d why %d code %u, commits %d, confirms %d\n%.2500s", what, st, \
		       why, code, (a)->sae_commits, (a)->sae_confirms, osal_logbuf);              \
		if (st == WLAN_RUN)                                                               \
			both_ways(a, what);                                                       \
	} while (0)
#define FORGET                             \
	do {                               \
		wiphy_lock(W->hw.wiphy);   \
		auth_forget_all(W);        \
		wiphy_unlock(W->hw.wiphy); \
	} while (0)

void t_wpa3(void)
{
	if (!up())
		return;
	struct air_ap *a = air_add("Three", "correct horse", 36, 1, AKM_SAE),
		      *m = air_add("Mixed", "correct horse", 40, 1, AKM_SAE),
		      *c = air_add("Can", "correct horse", 6, 0, AKM_PSK),
		      *p = air_add("Must", "correct horse", 11, 0, AKM_PSK_SHA256),
		      *q = air_add("Must2", "correct horse", 1, 0, AKM_PSK),
		      *o = air_add("Old", "correct horse", 44, 1, AKM_PSK);
	air_sec(a, SEC_SAE, true);
	air_sec(m, SEC_MIXED, false);
	air_sec(c, SEC_PSK_CAN, false);
	air_sec(p, SEC_PSK256_MUST, false);
	air_sec(q, SEC_PSK_MUST, false);
	scan(NULL);
	/* with hash to element and without; new keys; ordered farewell */
	for (int h = 1; h >= 0; h--) {
		wlan_leave(W);
		wlan_scan_stop(W);
		air_sec(a, SEC_SAE, h);
		scan(NULL);
		a->sae_commits = a->sae_confirms = a->robust = 0;
		FORGET;
		CHECK(!joinw("Three", "correct horse", false, true));
		GOOD(a, h ? "SAE, hash to element" : "SAE, hunting and pecking");
		CHECKF(a->sae_commits == 1 && a->sae_confirms == 1 && W->mfp &&
			       W->igtk[a->k.igtk_idx] && W->supp.akm == AKM_SAE,
		       "%d %d %d", a->sae_commits, a->sae_confirms, W->supp.akm);
		air_rekey(a);
		CHECK(UNTIL(a->m_stage == 5 && W->igtk[a->k.igtk_idx], 500));
		both_ways(a, "after a new group key");
		air_leave_all(a, 3, 2);
		air_leave_all(a, 3, 1);
		osal_sleep_us(20000);
		CHECK(st == WLAN_RUN);
		air_rekey_pair(a);
		osal_sleep_us(50000);
		CHECK(UNTIL(a->m_stage == 5, 1500));
		both_ways(a, "after a new pairwise key");
		a->sae_busy = h ? 2 : 1;
		int d = a->deauths, r = a->robust;
		wlan_leave(W);
		CHECK(UNTIL(a->deauths == d + 1, 500) && a->robust == r + 1);
		/* it is busy and wants its token back; frames get lost */
		FORGET;
		a->sae_commits = a->sae_tokens = 0;
		CHECK(!joinw("Three", "correct horse", true, false));
		GOOD(a, "with a token");
		CHECKF(a->sae_tokens == 1 && !fw.tx_bad, "%d %d", a->sae_tokens, fw.tx_bad);
		a->sae_busy = 0;
		for (int k = 0; k < 4; k++) {
			wlan_leave(W);
			FORGET;
			if (k == 0)
				a->drop_first = true;
			if (k == 1)
				a->lose_commit = 1;
			if (k == 2)
				a->lose_confirm = 2;
			if (k == 3)
				a->lose_commit = a->lose_confirm = 1;
			CHECK(!joinw("Three", "correct horse", false, true));
			GOOD(a, "with lost frames");
		}
		/* another password: told by the access point, or only by its silence */
		for (int k = 0; k < 2; k++) {
			wlan_leave(W);
			a->sae_quiet = k;
			CHECK(!joinw("Three", "wrong password", false, true));
			CHECKF(UNTIL(gone, 9000) && why == WHY_KEYS && !a->authed,
			       "%d: why %d code %u", k, why, code);
		}
		a->sae_quiet = 0;
		a->sae_have = false;
		/* it does not want the group, or anything */
		for (int k = 0; k < 2; k++) {
			FORGET;
			a->sae_status = k ? 77 : 1;
			CHECK(!joinw("Three", "correct horse", false, true));
			CHECKF(UNTIL(gone, 9000) && why == WHY_AUTH_REFUSED && code == (k ? 77 : 1),
			       "%d: why %d code %u", k, why, code);
		}
		a->sae_status = 0;
		/* nobody there */
		a->deaf = true;
		CHECK(!joinw("Three", "correct horse", false, true));
		CHECK(UNTIL(gone, 9000) && why == WHY_NO_ANSWER);
		a->deaf = false;
	}
	/* the kept key: back without SAE; forgotten by the access point; not for another password;
	 * not after leaving for good */
	FORGET;
	a->pmkid_used = a->pmkid_unknown = a->sae_commits = 0;
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "SAE");
	air_deauth(a, 3, false);
	CHECK(UNTIL(gone, 500) && why == WHY_SENT_AWAY);
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "with the kept key");
	CHECKF(a->pmkid_used == 1 && a->sae_commits == 1, "%d %d", a->pmkid_used, a->sae_commits);
	air_deauth(a, 3, false);
	CHECK(UNTIL(gone, 500));
	a->pmkid_have = false;
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "after the access point forgot the key");
	CHECKF(a->pmkid_unknown == 1 && a->sae_commits == 2, "%d %d", a->pmkid_unknown,
	       a->sae_commits);
	air_deauth(a, 3, false);
	CHECK(UNTIL(gone, 500));
	CHECK(!joinw("Three", "another word", false, true));
	CHECK(UNTIL(gone, 9000) && why == WHY_KEYS && a->pmkid_used == 1);
	a->sae_have = false;
	/* the access point still has a protected connection with us: it lets us wait, once or for
	 * good */
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "SAE");
	wlan_leave(W);
	a->comeback = 1;
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "after waiting");
	CHECK(!a->comeback);
	wlan_leave(W);
	a->comeback = 9;
	CHECK(!joinw("Three", "correct horse", false, true));
	CHECKF(UNTIL(gone, 5000) && why == WHY_ASSOC_REFUSED && code == 30, "%d %d", why, code);
	a->comeback = 0;
	/* farewells that nobody signed: the access point is asked when they look like its own; it
	 * still knows us. Then it does not answer */
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "SAE");
	a->sq_asked = 0;
	air_forge(a, 1, false);
	air_forge(a, 3, true);
	osal_sleep_us(300000);
	CHECK(st == WLAN_RUN && !a->sq_asked);
	air_forge(a, 7, false);
	CHECK(UNTIL(W->sq_good == 1, 1000));
	air_forge(a, 6, true);
	osal_sleep_us(1300000);
	CHECKF(st == WLAN_RUN && a->sq_asked == 1 && !W->sq_n, "%d %d", a->sq_asked, W->sq_n);
	both_ways(a, "after forged farewells");
	for (int k = 1; k < 4; k++) {
		air_leave_all(a, 7, k);
		osal_sleep_us(20000);
		CHECKF(st == WLAN_RUN, "%d", k);
	}
	for (int k = 0; k < 3; k++) {
		int n = a->sq_answered;
		air_query(a);
		CHECK(UNTIL(a->sq_answered == n + 1, 500));
		mock_lock();
		a->txmpn--;
		mock_unlock();
		long rp = W->rx_replay;
		air_query(a);
		CHECK(UNTIL(W->rx_replay == rp + 1, 500) && a->sq_answered == n + 1);
		mock_lock();
		a->sq_id--;
		mock_unlock();
	}
	both_ways(a, "after repetitions");
	W->sq_last = 0;
	a->sq_deaf = true;
	a->sq_asked = 0;
	u64 t = osal_ns();
	air_forge(a, 7, false);
	CHECKF(UNTIL(gone, 3000) && why == WHY_SENT_AWAY && code == 2 && a->sq_asked >= 4,
	       "why %d code %u asked %d", why, code, a->sq_asked);
	t = (osal_ns() - t) / 1000000;
	CHECKF(t > 900 && t < 1800, "%llu ms", t);
	a->sq_deaf = false;
	/* the real farewell to everybody; the real one to us */
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "SAE");
	air_leave_all(a, 3, 0);
	CHECKF(UNTIL(gone, 500) && why == WHY_SENT_AWAY && code == 3, "%d %d", why, code);
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "SAE");
	air_deauth(a, 5, true);
	CHECK(UNTIL(gone, 500) && why == WHY_SENT_AWAY && code == 5);
	/* block agreements travel protected as well */
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "SAE");
	{
		int n = a->rx_data;
		for (int i = 0; i < 1500; i++) {
			while (W->full)
				osal_sleep_us(200);
			wlan_send(W, frame(far_, 0x800, 700, i));
		}
		CHECK(UNTIL(a->rx_data >= n + 1500, 5000) && a->ba_asked >= 1 && a->agg);
		air_addba(a, 100, 64, 1);
		CHECK(UNTIL(a->ba_rx, 500));
		air_delba(a, true);
		CHECK(UNTIL(!W->brx[0], 500));
	}
	/* networks with both; networks with WPA2 and protected management frames; the old kind */
	m->sae_commits = 0;
	CHECK(!joinw("Mixed", "correct horse", true, false));
	GOOD(m, "WPA2 and WPA3: WPA3");
	CHECK(m->sae_commits == 1 && W->mfp && m->k.akm == AKM_SAE);
	CHECK(!join("Mixed", "correct horse", NULL));
	GOOD(m, "WPA2 and WPA3, only a WPA2 key");
	CHECK(m->sae_commits == 1 && W->mfp && m->k.akm == AKM_PSK);
	CHECK(!join("Can", "correct horse", NULL));
	GOOD(c, "WPA2, can protect");
	CHECK(W->mfp && c->k.akm == AKM_PSK_SHA256);
	CHECK(!join("Must", "correct horse", NULL));
	GOOD(p, "WPA2, must protect, SHA-256");
	CHECK(W->mfp && W->igtk[0]);
	CHECK(!joinw("Must2", "correct horse", false, false));
	GOOD(q, "WPA2, must protect");
	CHECK(W->mfp && q->k.akm == AKM_PSK);
	air_forge(q, 3, false);
	osal_sleep_us(20000);
	CHECK(st == WLAN_RUN);
	CHECK(!joinw("Old", "correct horse", false, false));
	GOOD(o, "WPA2 as before, with the password");
	CHECK(!W->mfp && !W->igtk[0]);
	air_forge(o, 3, false);
	CHECK(UNTIL(gone, 500) && why == WHY_SENT_AWAY);
	CHECK(joinw("Old", "correct horse", true, true) == -EPROTONOSUPPORT &&
	      joinw("Can", "correct horse", true, true) == -EPROTONOSUPPORT &&
	      join("Three", "correct horse", NULL) == -EPROTONOSUPPORT &&
	      joinw("Old", "short", false, false) == -EPROTONOSUPPORT);
	CHECK(zero(&W->sae, sizeof(W->sae)) && zero(W->jn.pw, sizeof(W->jn.pw)) &&
	      zero(&W->supp, sizeof(W->supp)));
	{
		bool found = false;
		for (size_t i = 0; i + 8 < strlen(osal_logbuf); i++)
			if (!memcmp(osal_logbuf + i, "correct horse", 8))
				found = true;
		CHECK(!found);
	}
	down();
}

/* damaged and invented frames at every step of the way in, and in the protected connection */
void t_wpa3_damage(void)
{
	u8 f[900], g[900], c[SAE_COMMIT_MAX];
	if (!up())
		return;
	struct air_ap *a = air_add("Three", "correct horse", 36, 1, AKM_SAE);
	air_sec(a, SEC_SAE, true);
	scan(NULL);
	R1 = 31;
	int ended = 0;
	for (int i = 0; i < 60; i++) {
		if (i == 30) {
			air_sec(a, SEC_SAE, false);
			scan(NULL);
		}
		a->deaf = true;
		CHECK(!joinw("Three", "correct horse", false, true));
		if (i % 3 == 0) {
			a->deaf = false;
			a->lose_confirm = 1;
			osal_sleep_us(60000);
			a->deaf = true;
		}
		size_t cn = sae_write_commit(&W->sae, NULL, 0, c);
		for (int k = 0; k < 150; k++) {
			u32 n = air_hdr(a, f, 0xb0, W->mac);
			put_unaligned_le16(rnd(9) ? 3 : 0, f + n);
			put_unaligned_le16(1 + rnd(9) / 5, f + n + 2);
			put_unaligned_le16(
				(const u16[]){76, a->h2e ? 126 : 0, 76, a->h2e ? 0 : 126}[rnd(4)],
				f + n + 4);
			n += 6;
			memcpy(f + n, c, cn);
			if (rnd(2)) {
				f[n] = 19;
				f[n + 1] = 0;
			}
			if (get_unaligned_le16(f + 28) == 76 && rnd(3)) {
				f[n] = 19;
				f[n + 1] = 0;
				if (a->h2e) {
					f[n + 2] = 255;
					f[n + 3] = rnd(60);
					f[n + 4] = 93;
				}
			}
			n += rnd(3) ? cn : rnd(cn + 1);
			if (rnd(2))
				f[30 + rnd(cn)] ^= 1 << rnd(8);
			into(f, n, false);
			if (k % 10 == 0)
				osal_sleep_us(2000);
		}
		osal_sleep_us(20000);
		ended += gone;
		CHECK(st != WLAN_RUN);
		a->deaf = false;
		a->lose_confirm = 0;
		a->sae_have = false;
		wlan_leave(W);
	}
	fw.tx_bad = 0;
	CHECK(!joinw("Three", "correct horse", false, true));
	GOOD(a, "after damaged frames");
	int g0 = gone;
	/* damaged protected frames, among them farewells: a wrong number, no check sum, cut off.
	 * The card's word ("decrypted") is only given to what it could decrypt, so an intact one is
	 * left out */
	for (int i = 0; i < 20000; i++) {
		static const u16 kind[] = {0xd0, 0xc0, 0xa0, 0xd0};
		u16 fc = kind[rnd(4)];
		bool mc = rnd(3) == 0;
		u32 n = air_hdr(a, f, fc, mc ? all : W->mac);
		f[n++] = rnd(12);
		f[n++] = rnd(4);
		for (int k = rnd(30); k > 0; k--)
			f[n++] = rnd(256);
		if (mc) {
			static const u8 z[8];
			f[n] = 76;
			f[n + 1] = 16;
			put_unaligned_le16(rnd(8), f + n + 2);
			for (int k = 0; k < 6; k++)
				f[n + 4 + k] = rnd(256);
			memcpy(f + n + 10, z, 8);
			n += 18;
			for (int k = rnd(3); k > 0; k--)
				f[24 + rnd(n - 24)] = rnd(256);
			n -= rnd(4) ? 0 : rnd(n - 23);
		} else if (rnd(2)) {
			f[1] |= 0x40;
			for (int k = 24; k < 32; k++)
				f[k] = rnd(256);
			n = n < 32 ? 32 : n;
			n -= rnd(3) ? 0 : rnd(9);
		}
		memcpy(g, f, n);
		into(g, n, false);
	}
	osal_sleep_us(1500000);
	CHECKF(gone == g0 && st == WLAN_RUN, "gone %d, why %d code %u", gone - g0, why, code);
	fw.tx_bad = 0;
	both_ways(a, "after damaged protected frames");
	printf("forged authentication frames: %d of 60 attempts ended early; protected %ld, "
	       "unprotected %ld, wrong %ld\n",
	       ended, W->rx_protected, W->rx_unprot, W->rx_bad);
	down();
}

/* ---- short breaks, mended before anybody above hears of them (keep_try) ---- */
static volatile int m_told;
static volatile enum wlan_why m_why;

static void m_state(void *a, enum wlan_state s, enum wlan_why why, u16 code)
{
	if (s == WLAN_IDLE && why > WHY_ASKED) {
		m_told++;
		m_why = why;
	}
}

void t_mend(void)
{
	static struct keep K;
	static const struct keep_ops ops = {NULL, NULL, ev_rx, NULL, ev_scan, m_state};
	if (!up())
		return;
	wlan_down(W);
	CHECK(!keep_up(&K, W, &ops));
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK),
		      *o = air_add("open", NULL, 6, 0, 0);
	scan(NULL);
	struct wlan_join j = {.ssid_len = 4, .has_pmk = true, .has_bssid = true};
	memcpy(j.ssid, "Home", 4);
	memcpy(j.bssid, a->bssid, 6);
	wpa_psk("correct horse", 13, j.ssid, 4, j.pmk);
	u64 t;
#define KJOIN                     \
	CHECK(!keep_try(&K, &j)); \
	CHECKF(UNTIL(K.up && a->ptk_on, 4000), "%.2000s", osal_logbuf)
#define MENDED(what, ms)                                                                      \
	do {                                                                                  \
		t = osal_ns();                                                                \
		CHECKF(UNTIL(K.mended == n + 1 && a->ptk_on, ms),                             \
		       "%s: mended %d, told %d why %d state %d\n%.2500s", what, K.mended - n, \
		       m_told, m_why, W->state, osal_logbuf);                                 \
		printf("%s: back after %llu ms\n", what, (osal_ns() - t) / 1000000);          \
		CHECK(!m_told);                                                               \
		both_ways(a, what);                                                           \
	} while (0)
	KJOIN;
	both_ways(a, "joined");
	int n = K.mended = 0;
	m_told = 0;
	air_deauth(a, 7, false);
	MENDED("sent away", 1500);
	K.mend_quick = 0;
	n = K.mended;
	air_deauth(a, 3, true);
	MENDED("sent away, disassociated", 1500);

	/* channel changes, each kind of announcement; silence when it is asked for */
	static const struct {
		int ch, count, mode, kind;
	} c[] = {{44, 5, 1, 0}, {149, 3, 0, 1}, {36, 4, 1, 2}, {40, 1, 0, 0}};

	for (int i = 0; i < 4; i++) {
		K.mend_quick = 0;
		n = K.mended;
		a->csa_wrong = 0;
		air_csa(a, c[i].ch, c[i].count, c[i].mode, c[i].kind);
		osal_sleep_us(130000);
		if (c[i].mode) {
			int d = a->rx_data;
			wlan_send(W, frame(far_, 0x800, 100, 1));
			osal_sleep_us(60000);
			CHECK(a->rx_data == d && !a->csa_wrong);
		}
		MENDED("another channel", 3000);
		CHECKF(W->vif->bss_conf.chanreq.oper.chan->center_freq == 5000 + 5 * c[i].ch, "%d",
		       W->vif->bss_conf.chanreq.oper.chan->center_freq);
	}
	/* somebody says in its name that it moves; it does not */
	K.mend_quick = 0;
	n = K.mended;
	{
		u8 f[1300];
		mock_lock();
		a->csa_ch = 48;
		a->csa_left = 1;
		a->csa_mode = 1;
		a->csa_kind = 0;
		u32 l = air_beacon(a, f, false);
		a->csa_left = 0;
		air_send(a, f, l, false);
		mock_unlock();
	}
	MENDED("a false announcement", 3000);
	CHECK(W->vif->bss_conf.chanreq.oper.chan->center_freq == 5200);
	/* gone for a moment */
	K.mend_quick = 0;
	n = K.mended;
	a->silent = true;
	fw.tx_status = 1;
	CHECK(UNTIL(!K.up, 9000));
	osal_sleep_us(1500000);
	a->silent = false;
	fw.tx_status = 0;
	a->assoced = a->ptk_on = false;
	MENDED("silent for a while", 4000);
	/* gone for good: told once, with the first reason, and not later than the limit */
	K.mend_quick = 0;
	a->silent = true;
	fw.tx_status = 1;
	CHECK(UNTIL(!K.up, 9000));
	t = osal_ns();
	CHECKF(UNTIL(m_told, 9000) && m_why == WHY_LOST, "why %d", m_why);
	t = (osal_ns() - t) / 1000000;
	CHECKF(t > 4000 && t < 7500, "%llu ms", t);
	CHECK(zero(&K.j, sizeof(K.j)));
	osal_sleep_us(500000);
	CHECK(m_told == 1 && W->state == WLAN_IDLE);
	a->silent = false;
	fw.tx_status = 0;
	/* refused, a changed password, thrown out again and again: told */
	scan(NULL);
	KJOIN;
	m_told = 0;
	a->assoc_status = 17;
	air_deauth(a, 5, false);
	CHECK(UNTIL(m_told == 1, 2000) && m_why == WHY_SENT_AWAY);
	a->assoc_status = 0;
	KJOIN;
	m_told = 0;
	K.mend_quick = 0;
	n = K.mended;
	for (int i = 0; i < 3; i++) {
		air_deauth(a, 5, false);
		CHECK(UNTIL(K.mended == n + i + 1 && a->ptk_on, 2000));
	}
	CHECK(!m_told);
	air_deauth(a, 5, false);
	CHECK(UNTIL(m_told == 1, 500));
	/* asked for something else in the middle of it: leaving, another network, a scan, switching
	 * off */
	KJOIN;
	m_told = 0;
	air_deauth(a, 7, false);
	osal_sleep_us(3000);
	keep_leave(&K);
	osal_sleep_us(600000);
	CHECK(!m_told && W->state == WLAN_IDLE && !K.mend && zero(&K.j, sizeof(K.j)));
	{
		struct wlan_join p = {.ssid_len = 4};
		memcpy(p.ssid, "open", 4);
		KJOIN;
		air_deauth(a, 7, false);
		osal_sleep_us(30000);
		CHECK(!keep_try(&K, &p));
		CHECK(UNTIL(K.up && W->state == WLAN_RUN && !memcmp(W->bssid, o->bssid, 6), 3000));
		both_ways(o, "the other network");
	}
	KJOIN;
	n = K.mended;
	m_told = 0;
	air_deauth(a, 7, false);
	osal_sleep_us(2000);
	{
		int r = wlan_scan(W, NULL, 0, WSCAN_6GHZ);
		(void)r;
	}
	MENDED("with a scan in the middle", 9000);
	for (int i = 0; i < 12; i++) {
		KJOIN;
		if (i & 1)
			air_csa(a, a->ch == 36 ? 44 : 36, 1, 1, 0);
		else
			air_deauth(a, 7, false);
		osal_sleep_us(i * 23000);
		keep_down(&K);
		CHECK(!K.up && !mock.powered);
		a->csa_left = 0;
		CHECK(!keep_up(&K, W, &ops));
		scan(NULL);
	}
	keep_down(&K);
	{
		static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
		CHECK(!wlan_up(W, &ev));
	}
	down();
}

/* ---- over to another access point of the same network ---- */
static int moved;

static void r_state(void *a, enum wlan_state s, enum wlan_why why, u16 code)
{
	if (s == WLAN_RUN && why == WHY_MOVED)
		moved++;
	m_state(a, s, why, code);
}

static int r_signal(void *a)
{
	int r = 0;
	struct wbss *x;
	spin_lock(&W->l);
	list_for_each_entry (x, &W->bss, l)
		if (ether_addr_equal(x->b.bssid, W->bssid))
			r = x->b.signal / 100;
	spin_unlock(&W->l);
	return r;
}

void t_roam(void)
{
	static struct keep K;
	static const struct keep_ops ops = {NULL,    NULL,    ev_rx, NULL,
					    ev_scan, r_state, NULL,  r_signal};
	if (!up())
		return;
	wlan_down(W);
	CHECK(!keep_up(&K, W, &ops));
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK),
		      *b = air_add("Home", "correct horse", 44, 1, AKM_PSK),
		      *c = air_add("Home", "correct horse", 6, 0, AKM_PSK),
		      *x = air_add("other", "correct horse", 40, 1, AKM_PSK);
	x->dbm = -30;
	struct wlan_join j = {.ssid_len = 4, .has_pmk = true, .has_bssid = true};
	memcpy(j.ssid, "Home", 4);
	memcpy(j.bssid, a->bssid, 6);
	wpa_psk("correct horse", 13, j.ssid, 4, j.pmk);
	u64 t;
#define SOON                                          \
	do {                                          \
		wiphy_lock(W->hw.wiphy);              \
		K.since = osal_ns() - 30000000000ull; \
		K.roam_next = 0;                      \
		wiphy_unlock(W->hw.wiphy);            \
	} while (0)
#define TO(ap, what, ms)                                                                       \
	do {                                                                                   \
		SOON;                                                                          \
		t = osal_ns();                                                                 \
		CHECKF(UNTIL(moved == n + 1 && (ap)->ptk_on, ms),                              \
		       "%s: moved %d, told %d, signal %d, state %d\n%.2500s", what, moved - n, \
		       m_told, r_signal(NULL), W->state, osal_logbuf);                         \
		printf("%s: over after %llu ms\n", what, (osal_ns() - t) / 1000000);           \
		CHECK(!m_told && K.up && !memcmp(W->bssid, (ap)->bssid, 6) && (ap)->re);       \
		both_ways(ap, what);                                                           \
		n = moved;                                                                     \
	} while (0)
	moved = 0;
	int n = 0;
	b->dbm = -50;
	c->dbm = -80;
	scan(NULL);
	KJOIN;
	both_ways(a, "joined");
	m_told = 0;
	int s0 = fw.scans;
	/* a good signal: nothing happens, however good the others are */
	a->dbm = -74;
	SOON;
	osal_sleep_us(7000000);
	CHECK(!moved && fw.scans == s0);
	/* weak: over to the better one, not to a stranger; the old one is not sent a farewell */
	int d = a->deauths;
	a->dbm = -78;
	TO(b, "a weak signal", 12000);
	CHECK(a->deauths == d && !a->assoced);
	/* weak, and nobody is 12 dB better: stays, and searches less and less often */
	a->dbm = -75;
	b->dbm = -80;
	s0 = fw.scans;
	SOON;
	osal_sleep_us(9000000);
	CHECKF(moved == n && fw.scans > s0 && fw.scans < s0 + 3 && K.roam_wait >= 10000 && K.up,
	       "%d scans, wait %u", fw.scans - s0, K.roam_wait);
	both_ways(b, "staying");
	/* only 2.4 GHz is strong; later back to 5 GHz, not before that is strong */
	c->dbm = -50;
	TO(c, "to 2.4 GHz", 12000);
	a->dbm = -70;
	SOON;
	osal_sleep_us(4500000);
	CHECK(moved == n);
	a->dbm = -60;
	SOON;
	K.roam_n = 0;
	TO(a, "back to 5 GHz", 9000);
	/* the new one refuses, does not answer, has another password: back at the old one, nobody
	 * is told; and it is not tried again at once */
	for (int i = 0; i < 4; i++) {
		int r = K.mended, nd;
		a->dbm = -82;
		b->dbm = c->dbm = -90;
		struct air_ap *z = i == 3 ? c : b;
		z->dbm = -45;
		z->assoc_status = i == 0 ? 17 : 0;
		z->deaf = i == 1;
		z->no_eapol = false;
		if (i == 2) {
			z->k.pmk[0] ^= 1;
		}
		if (i == 3)
			z->auth_status = 1;
		wiphy_lock(W->hw.wiphy);
		struct wbss *q;
		spin_lock(&W->l);
		list_for_each_entry (q, &W->bss, l)
			q->failed = 0;
		spin_unlock(&W->l);
		wiphy_unlock(W->hw.wiphy);
		scan(NULL);
		SOON;
		CHECKF(UNTIL(K.mended == r + 1 && a->ptk_on, 25000),
		       "round %d: mended %d told %d why %d\n%.2500s", i, K.mended - r, m_told,
		       m_why, osal_logbuf);
		CHECK(!m_told && moved == n && !memcmp(W->bssid, a->bssid, 6));
		both_ways(a, "back at the old one");
		SOON;
		nd = b->probes;
		(void)nd;
		osal_sleep_us(7000000);
		CHECKF(K.mended == r + 1 && K.up, "round %d", i);
		z->assoc_status = z->auth_status = 0;
		z->deaf = false;
		if (i == 2)
			z->k.pmk[0] ^= 1;
	}
	/* both are gone in the middle of it: told once */
	{
		struct wbss *q;
		spin_lock(&W->l);
		list_for_each_entry (q, &W->bss, l)
			q->failed = 0;
		spin_unlock(&W->l);
	}
	b->dbm = -45;
	c->dbm = -90;
	b->deaf = true;
	m_told = 0;
	scan(NULL);
	SOON;
	CHECK(UNTIL(K.roam, 12000));
	a->silent = true;
	CHECKF(UNTIL(m_told == 1, 9000) && m_why == WHY_LOST, "%d %d", m_told, m_why);
	CHECK(W->state == WLAN_IDLE && zero(&K.j, sizeof(K.j)));
	a->silent = b->deaf = false;
	/* by hand; nobody else there; switched off */
	a->dbm = b->dbm = 0;
	c->dbm = 0;
	scan(NULL);
	KJOIN;
	m_told = 0;
	n = moved;
	keep_roaming = 2;
	CHECKF(UNTIL(moved == n + 1 && K.up, 9000) && keep_roaming == 1, "%d", keep_roaming);
	a->on = b->on = c->on = false;
	{
		struct air_ap *z = !memcmp(W->bssid, a->bssid, 6)   ? a
				   : !memcmp(W->bssid, b->bssid, 6) ? b
								    : c;
		z->on = true;
		both_ways(z, "by hand");
		n = moved;
		scan_flush(W);
		keep_roaming = 2;
		CHECKF(UNTIL(keep_roaming == 1, 16000) && moved == n && K.up, "%d", keep_roaming);
		both_ways(z, "nobody else");
	}
	a->on = b->on = c->on = true;
	keep_roaming = 0;
	a->dbm = -85;
	b->dbm = -85;
	c->dbm = -85;
	SOON;
	s0 = fw.scans;
	osal_sleep_us(8000000);
	CHECK(fw.scans == s0 && K.up && moved == n);
	keep_roaming = 1;
	a->dbm = b->dbm = c->dbm = 0;
	/* leaving, another join, a search of somebody else, switching off, at any moment of it */
	for (int i = 0; i < 24; i++) {
		memcpy(j.bssid, a->bssid, 6);
		scan(NULL);
		KJOIN;
		m_told = 0;
		keep_roaming = 2;
		int k = i % 4, w = (i / 4) * 40000 + rnd(30000);
		if (i & 1)
			UNTIL(K.roam, 3000);
		else
			UNTIL(K.roam_scan || K.roam, 3000);
		osal_sleep_us(w);
		if (k == 0) {
			keep_leave(&K);
			osal_sleep_us(300000);
			CHECK(W->state == WLAN_IDLE && !K.mend && !K.roam &&
			      zero(&K.j, sizeof(K.j)));
		} else if (k == 1) {
			CHECK(!keep_try(&K, &j));
			CHECK(UNTIL(K.up && W->state == WLAN_RUN, 5000));
		} else if (k == 2) {
			keep_scan_free(&K);
			int r = wlan_scan(W, NULL, 0, WSCAN_6GHZ);
			CHECKF(!r || K.mend || r == -EBUSY, "%d", r);
			CHECKF(UNTIL(K.up && !W->scanning, 9000), "%.2000s", osal_logbuf);
		} else {
			keep_down(&K);
			CHECK(!K.up && !mock.powered);
			CHECK(!keep_up(&K, W, &ops));
		}
		keep_roaming = 1;
	}
	keep_down(&K);
	{
		static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
		CHECK(!wlan_up(W, &ev));
	}
	down();
}

/* the same kept: short breaks and roaming with WPA3, with the kept keys, which end with the
 * connection */
void t_wpa3_keep(void)
{
	static struct keep K;
	static const struct keep_ops ops = {NULL,    NULL,    ev_rx, NULL,
					    ev_scan, r_state, NULL,  r_signal};
	if (!up())
		return;
	wlan_down(W);
	CHECK(!keep_up(&K, W, &ops));
	struct air_ap *a = air_add("Three", "correct horse", 36, 1, AKM_SAE),
		      *b = air_add("Three", "correct horse", 44, 1, AKM_SAE),
		      *old = air_add("Three", "correct horse", 6, 0, AKM_PSK);
	air_sec(a, SEC_SAE, true);
	air_sec(b, SEC_MIXED, false);
	scan(NULL);
	u64 t;
	struct wlan_join j = pw_join("Three", "correct horse", false, true);
	j.has_bssid = true;
	memcpy(j.bssid, a->bssid, 6);
	old->dbm = -30;
	KJOIN;
	both_ways(a, "joined");
	m_told = 0;
	int n = K.mended = 0, c = a->sae_commits;
	air_deauth(a, 7, false);
	MENDED("sent away, WPA3", 1500);
	CHECKF(a->sae_commits == c && a->pmkid_used == 1, "%d %d", a->sae_commits - c,
	       a->pmkid_used);
	K.mend_quick = 0;
	n = K.mended;
	air_forge(a, 7, false);
	osal_sleep_us(400000);
	CHECK(K.up && K.mended == n && W->sq_good);
	a->silent = true;
	fw.tx_status = 1;
	CHECK(UNTIL(!K.up, 9000));
	osal_sleep_us(500000);
	a->silent = false;
	fw.tx_status = 0;
	a->assoced = a->ptk_on = a->pmkid_have = false;
	MENDED("silent for a while, key forgotten there", 5000);
	CHECK(a->pmkid_unknown == 1);
	n = moved = 0;
	keep_roaming = 2;
	TO(b, "to the other access point, WPA3", 9000);
	CHECK(b->sae_commits == 1 && W->mfp);
	keep_roaming = 2;
	c = a->sae_commits;
	int u = a->pmkid_used;
	TO(a, "and back with the kept key", 9000);
	CHECK(a->sae_commits == c && a->pmkid_used == u + 1);
	CHECK(!old->assoced);
	keep_leave(&K);
	CHECK(zero(W->pmksa, sizeof(W->pmksa)) && zero(&K.j, sizeof(K.j)) &&
	      zero(&W->sae, sizeof(W->sae)) && W->state == WLAN_IDLE);
	/* the password was changed there */
	KJOIN;
	m_told = 0;
	a->sae_pw = "another horse";
	b->silent = true;
	a->pmkid_have = false;
	K.mend_quick = 0;
	air_deauth(a, 7, false);
	CHECKF(UNTIL(m_told == 1, 12000), "%d", W->state);
	CHECK(zero(&K.j, sizeof(K.j)));
	a->sae_pw = a->psk;
	b->silent = false;
	keep_down(&K);
	{
		static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
		CHECK(!wlan_up(W, &ev));
	}
	down();
}

/* ---- Wi-Fi 6 ---- */
static struct rtw89_sta_link *slink(void)
{
	return rtw89_get_designated_link((struct rtw89_sta *)W->sta->drv_priv);
}

static bool he_count;

static void he_rx(void *a, struct sk_buff *s)
{
	if (he_count)
		ba_rx(a, s);
	else
		ev_rx(a, s);
}

void t_he(void)
{
	static const struct wlan_events ev = {NULL, ev_scan, ev_state, he_rx};
	u8 d[1500];
	if (!up())
		return;
	wlan_down(W);
	CHECK(!wlan_up(W, &ev));
	struct air_ap *a = air_add("Six", "correct horse", 36, 1, AKM_PSK),
		      *b = air_add("Six2", "correct horse", 6, 0, AKM_PSK),
		      *o = air_add("Six3", "correct horse", 40, 1, AKM_SAE);
	struct ieee80211_bss_conf *c = &W->vif->bss_conf;
	a->ax = b->ax = o->ax = 1;
	air_sec(o, SEC_SAE, true);
	a->sink = sink;
	R1 = 12;
	memset(d, 3, sizeof(d));
	for (int w = 80; w <= 160; w += 80) {
		wlan_leave(W);
		a->ba_on = 0;
		a->gaps = 0;
		a->width = w;
		a->color = 11 + w / 80;
		scan(NULL);
		{
			int k;
			CHECK(look("Six", &k).he && k == 1);
		}
		CHECK(!join("Six", "correct horse", NULL));
		GOOD(a, w == 160 ? "Wi-Fi 6, 160 MHz" : "Wi-Fi 6, 80 MHz");
		if (st != WLAN_RUN)
			break;
		struct rtw89_ra_info *ra = &slink()->ra;
		const struct ieee80211_link_sta *l = &W->sta->deflink;
		CHECK(a->ax_ok && W->he && l->he_cap.has_he && l->rx_nss == 2 &&
		      l->bandwidth ==
			      (w == 160 ? IEEE80211_STA_RX_BW_160 : IEEE80211_STA_RX_BW_80));
		CHECKF(c->chanreq.oper.width == (w == 160 ? NL80211_CHAN_WIDTH_160
							  : NL80211_CHAN_WIDTH_80) &&
			       c->chanreq.oper.center_freq1 == (w == 160 ? 5250 : 5210),
		       "%d %d", c->chanreq.oper.width, c->chanreq.oper.center_freq1);
		CHECK(rtw89_get_designated_link(vif_to_rtwvif(W->vif))->trigger && c->he_support &&
		      c->he_bss_color.enabled && c->he_bss_color.color == 11 + w / 80 &&
		      c->htc_trig_based_pkt_ext == 4 && c->frame_time_rts_th == 1023);
		CHECKF(ra->mode_ctrl & RTW89_RA_MODE_HE && !(ra->mode_ctrl & RTW89_RA_MODE_VHT) &&
			       (ra->ra_mask & RA_MASK_HE_2SS_RATES) &&
			       ra->bw_cap == (w == 160 ? RTW89_CHANNEL_WIDTH_160
						       : RTW89_CHANNEL_WIDTH_80),
		       "mode %x, rates %llx, width %d", ra->mode_ctrl, ra->ra_mask, ra->bw_cap);
		/* the rate that the card reports; from then on the driver tells in a control field
		 * how much is waiting */
		air_rate(a, 3, 11, 2, RTW89_GILTF_2XHE08, w == 160 ? 3 : 2);
		CHECK(UNTIL(slink()->ra_report.txrate.mcs == 11, 500));
		{
			u32 r = cfg80211_calculate_bitrate(&slink()->ra_report.txrate);
			CHECKF(r == (w == 160 ? 24019 : 12009) &&
				       slink()->ra_report.txrate.flags & RATE_INFO_FLAGS_HE_MCS,
			       "%u", r);
		}
		int h = a->htc;
		sk_next = sk_bad = sk_n = 0;
		flood(6000, 0);
		CHECKF(UNTIL(sk_n == 6000, 6000) && !sk_bad && !a->gaps, "%u of 6000, %u wrong",
		       sk_n, sk_bad);
		CHECKF(a->ba_want == 128 && a->agg > 300 && a->htc > h,
		       "window %u, aggregated %d, control fields %d", a->ba_want, a->agg,
		       a->htc - h);
	}
	/* a window as large as the card can: 64, asked for with 256; everything in its order */
	{
		u16 seq = 3990;
		u64 pn = 5000;
		u32 num = 0;
		he_count = true;
		rq_next = rq_n = rq_bad = rq_skipped = 0;
		air_addba(a, seq, 256, 1);
		CHECKF(UNTIL(a->ba_rx, 500) && a->ba_size == 64, "%u", a->ba_size);
		for (int round = 0; round < 40; round++) {
			int n = 1 + rnd(64), q[64];
			for (int i = 0; i < n; i++)
				q[i] = i;
			for (int i = n - 1; i > 0; i--) {
				int j = rnd(i + 1), x = q[i];
				q[i] = q[j];
				q[j] = x;
			}
			mock_lock();
			for (int i = 0; i < n; i++)
				MPDU(q[i], false);
			mock_unlock();
			seq = (seq + n) & 0xfff;
			pn += n;
			num += n;
			UNTIL(rq_n == num, 1000);
		}
		CHECKF(rq_n == num && !rq_bad && !rq_skipped, "%u of %u", rq_n, num);
		he_count = false;
	}
	/* the beacons change: the times for asked sending, the colour */
	{
		struct rtw89_vif_link *v = rtw89_get_designated_link(vif_to_rtwvif(W->vif));
		u8 *t = &v->tx_params[IEEE80211_AC_BE].mu_edca_param_rec.mu_edca_timer;
		CHECK(v->tx_params[IEEE80211_AC_BE].mu_edca && *t == 8);
		int n = W->bcn_changes;
		UNTIL(W->bcn, 500);
		osal_sleep_us(250000);
		CHECK(W->bcn_changes == n);
		a->mu_count++;
		a->color = 33;
		CHECK(UNTIL(W->bcn_changes == n + 1, 1000));
		CHECK(UNTIL(c->he_bss_color.color == 33, 500));
		osal_sleep_us(300000);
		CHECK(W->bcn_changes == n + 1 && st == WLAN_RUN);
	}
	/* received with a control field */
	{
		u8 f[200];
		int n = rxn;
		mock_lock();
		u32 l = 26;
		put_unaligned_le16(0x4288 | 0x8000, f);
		put_unaligned_le16(0, f + 2);
		memcpy(f + 4, a->sta, 6);
		memcpy(f + 10, a->bssid, 6);
		memcpy(f + 16, far_, 6);
		a->qseq = 2500;
		put_unaligned_le16(2500 << 4, f + 22);
		f[24] = 5;
		f[25] = 0;
		memset(f + l, 0x3f, 4);
		l += 4;
		u64 pn = a->txpn = 90000;
		f[l] = pn;
		f[l + 1] = pn >> 8;
		f[l + 2] = 0;
		f[l + 3] = 0x20;
		f[l + 4] = pn >> 16;
		f[l + 5] = f[l + 6] = f[l + 7] = 0;
		l += 8;
		memcpy(f + l, "\xaa\xaa\x03\0\0\0\x88\xb5", 8);
		l += 8;
		memset(f + l, 0x44, 40);
		l += 40;
		memset(f + l, 9, 8);
		l += 8;
		air_send(a, f, l, true);
		mock_unlock();
		CHECK(UNTIL(rxn == n + 1, 500));
	}
	both_ways(a, "after all that");
	/* 2.4 GHz; with WPA3 */
	CHECK(!join("Six2", "correct horse", NULL));
	GOOD(b, "Wi-Fi 6, 2.4 GHz");
	CHECK(W->he && b->ax_ok && c->he_support && slink()->ra.mode_ctrl & RTW89_RA_MODE_HE);
	CHECK(!joinw("Six3", "correct horse", false, true));
	GOOD(o, "Wi-Fi 6, WPA3");
	CHECK(W->he && W->mfp && o->ax_ok);
	{
		struct rtw89_ra_report *x = &slink()->ra_report;
		air_rate(o, 3, 9, 2, RTW89_GILTF_1XHE16, 2);
		UNTIL(x->txrate.mcs == 9, 500);
		both_ways(o, "Wi-Fi 6, WPA3, control fields");
		air_rekey(o);
		osal_sleep_us(100000);
		both_ways(o, "Wi-Fi 6, WPA3, new group key");
	}
	/* access points that contradict themselves or ask too much: ac; and switched off */
	for (int k = 2; k <= 5; k++) {
		wlan_leave(W);
		a->ax = k == 5 ? 1 : k;
		if (k == 5)
			wlan_no_he = 1;
		scan(NULL);
		CHECK(!join("Six", "correct horse", NULL));
		GOOD(a, "ac instead");
		CHECKF(!W->he && !c->he_support && !a->ax_ok &&
			       slink()->ra.mode_ctrl & RTW89_RA_MODE_VHT,
		       "%d", k);
	}
	wlan_no_he = 0;
	down();
}

/* ---- 6 GHz ---- */
void t_six(void)
{
	const struct mock_efuse was = mock_ef;
	static const struct mock_efuse card = {"US", 1, 0x3c, 1, 0, 0, 1, 2, 2, 2, 2, 5};
	mock_ef = card;
	if (!up())
		return;
	struct rtw89_dev *dv = W->hw.priv;
	UNTIL(!memcmp(dv->regulatory.regd->alpha2, "US", 2), 100);
	osal_sleep_us(5000);
	int k;
	struct wlan_net x;
	struct air_ap *a = air_add("Big", "correct horse", 36, 1, AKM_SAE),
		      *b = air_add("Big", "correct horse", 1, 2, AKM_SAE),
		      *p = air_add("Psc", "correct horse", 37, 2, AKM_SAE),
		      *n = air_add("Nobody tells", "correct horse", 9, 2, AKM_SAE),
		      *old = air_add("Old", "correct horse", 53, 2, AKM_PSK),
		      *o = air_add("Open", NULL, 69, 2, 0),
		      *c = air_add("Guest", "battery staple", 37, 2, AKM_SAE),
		      *g = air_add("Guest", "battery staple", 6, 0, AKM_PSK);
	a->ax = b->ax = p->ax = n->ax = old->ax = o->ax = c->ax = 1;
	air_sec(a, SEC_SAE, true);
	air_sec(b, SEC_SAE, true);
	air_sec(p, SEC_SAE, true);
	air_sec(n, SEC_SAE, true);
	air_sec(c, SEC_SAE, true);
	a->tells = b;
	b->power = 0;
	p->power = 1;
	air_child(p, c, 2);
	struct ieee80211_bss_conf *cf = &W->vif->bss_conf;
	scan(NULL);
	CHECKF(fw.chans[2] == 16 && !fw.open5, "%d channels, %d where it speaks first", fw.chans[2],
	       fw.open5);
	CHECKF(b->told_active == 1, "%d", b->told_active);
	x = look("Big", &k);
	CHECKF(k == 2, "%d", k);
	x = look("Psc", &k);
	CHECK(k == 1 && x.freq == 6135 && x.band == NL80211_BAND_6GHZ && x.he &&
	      x.rsn.akm == RSNBIT(AKM_SAE));
	x = look("Guest", &k);
	CHECKF(k == 2, "%d", k);
	look("Nobody tells", &k);
	CHECK(!k);
	/* one channel by name, whatever it is */
	{
		static const u16 f[] = {5995};
		int s = scans;
		CHECK(!wlan_scan_on(W, NULL, 0, WSCAN_6GHZ, f, 1));
		CHECK(UNTIL(scans > s, 5000));
		x = look("Nobody tells", &k);
		CHECK(k == 1 && x.freq == 5995);
	}
	for (int w = 80; w <= 160; w += 80) {
		wlan_leave(W);
		FORGET;
		b->width = w;
		scan(NULL);
		struct wlan_join j = pw_join("Big", "correct horse", false, false);
		CHECK(!wlan_connect(W, &j));
		GOOD(b, w == 160 ? "6 GHz, 160 MHz" : "6 GHz, 80 MHz");
		if (st != WLAN_RUN)
			break; /* taken before the one on 5 GHz */
		CHECK(b->ax_ok && W->he && W->mfp && W->supp.akm == AKM_SAE &&
		      !W->sta->deflink.ht_cap.ht_supported &&
		      !W->sta->deflink.vht_cap.vht_supported && W->sta->deflink.rx_nss == 2);
		CHECKF(cf->chanreq.oper.width == (w == 160 ? NL80211_CHAN_WIDTH_160
							   : NL80211_CHAN_WIDTH_80) &&
			       cf->chanreq.oper.center_freq1 == (w == 160 ? 6025 : 5985),
		       "%d %d", cf->chanreq.oper.width, cf->chanreq.oper.center_freq1);
		CHECKF(cf->power_type == IEEE80211_REG_LPI_AP &&
			       dv->regulatory.reg_6ghz_power == RTW89_REG_6GHZ_POWER_LPI &&
			       slink()->ra.mode_ctrl & RTW89_RA_MODE_HE,
		       "%d %d", cf->power_type, dv->regulatory.reg_6ghz_power);
		air_rate(b, 3, 11, 2, RTW89_GILTF_2XHE08, w == 160 ? 3 : 2);
		UNTIL(slink()->ra_report.txrate.mcs == 11, 500);
		int q = b->rx_data;
		for (int i = 0; i < 2000; i++) {
			while (W->full)
				osal_sleep_us(200);
			wlan_send(W, frame(far_, 0x800, 900, i));
		}
		CHECKF(UNTIL(b->rx_data >= q + 2000, 5000), "%d", b->rx_data - q);
		air_rekey(b);
		CHECK(UNTIL(b->m_stage == 5, 2000));
		both_ways(b, "6 GHz, new group key");
		scan(NULL);
		CHECK(st == WLAN_RUN);
		both_ways(b, "6 GHz, after a scan");
	}
	/* "standard power": only as strong as indoors. The network in another's beacon: joined, and
	 * it stays although it never sends a beacon itself */
	CHECK(!joinw("Psc", "correct horse", false, true));
	GOOD(p, "6 GHz, standard power");
	CHECK(cf->power_type == IEEE80211_REG_LPI_AP && !cf->nontransmitted);
	{
		struct wlan_join j = pw_join("Guest", "battery staple", false, true);
		j.has_bssid = true;
		memcpy(j.bssid, c->bssid, 6);
		wlan_leave(W);
		gone = 0;
		CHECK(!wlan_connect(W, &j));
		GOOD(c, "a network in another's beacon");
	}
	CHECK(cf->nontransmitted && cf->bssid_index == 2 && cf->bssid_indicator == 3 &&
	      !memcmp(cf->transmitter_bssid, p->bssid, 6));
	{
		long bc = W->beacons;
		osal_sleep_us(5000000);
		CHECKF(st == WLAN_RUN && W->beacons > bc + 20, "%ld beacons, state %d",
		       W->beacons - bc, st);
	}
	both_ways(c, "still there");
	air_forge(c, 7, false);
	osal_sleep_us(300000);
	CHECK(st == WLAN_RUN);
	wlan_leave(W);
	CHECK(!cf->nontransmitted);
	/* what is not allowed on 6 GHz: WPA2, nothing at all; ac; switched off */
	CHECK(joinw("Old", "correct horse", true, false) == -EPROTONOSUPPORT &&
	      join("Old", "correct horse", NULL) == -EPROTONOSUPPORT &&
	      join("Open", NULL, NULL) == -EACCES);
	wlan_no_he = 1;
	CHECK(joinw("Psc", "correct horse", false, true) == -EPROTONOSUPPORT);
	wlan_no_he = 0;
	CHECK(!join("Guest", "battery staple", g->bssid));
	GOOD(g, "the same name on 2.4 GHz");
	/* damaged beacons with both kinds of lists */
	{
		u8 f[2600];
		int g0 = gone;
		R1 = 99;
		for (int i = 0; i < 20000; i++) {
			struct air_ap *t = i & 1 ? p : a;
			bool six = i & 1;
			into_freq = six ? 6135 : 5180;
			into_band = six ? NL80211_BAND_6GHZ : NL80211_BAND_5GHZ;
			u32 l = air_beacon(t, f, false), m;
			if (rnd(4)) {
				for (u32 e = 36; e + 2 < l; e += 2 + f[e + 1])
					if (f[e] == 71 || f[e] == 201) {
						for (int z = 1 + rnd(3); z--;)
							f[e + 1 + rnd(1 + f[e + 1])] =
								rnd(rnd(2) ? 256 : 20);
						break;
					}
				m = rnd(3) ? l : rnd(l);
			} else
				m = damage(f, l, 24);
			if (f[0] != 0x80)
				f[0] = 0x80;
			into(f, m, false);
			if (i % 400 == 0) {
				osal_sleep_us(200);
				struct wsix six_[WSIX_MAX];
				struct cfg80211_ssid s_[2] = {{.ssid_len = 0},
							      {.ssid_len = 3, .ssid = "Big"}};
				rnr_collect(W, s_, i % 3, six_, 1 + rnd(WSIX_MAX));
			}
		}
		CHECK(gone == g0 && W->nbss <= WBSS_MAX);
		into_freq = 5180;
		into_band = NL80211_BAND_5GHZ;
		both_ways(g, "after damaged lists");
		scan_flush(W);
		scan(NULL);
	}
	down();
	/* a card without a country: not one channel of 6 GHz, whatever others tell; the country of
	 * the access point opens it for as long as we are there */
	mock_ef = was;
	if (!up())
		return;
	dv = W->hw.priv;
	osal_sleep_us(5000);
	a = air_add("Big", "correct horse", 36, 1, AKM_SAE);
	b = air_add("Big", "correct horse", 1, 2, AKM_SAE);
	a->ax = b->ax = 1;
	air_sec(a, SEC_SAE, true);
	air_sec(b, SEC_SAE, true);
	a->tells = b;
	scan(NULL);
	look("Big", &k);
	CHECKF(k == 1 && !fw.chans[2], "%d networks, %d channels", k, fw.chans[2]);
	static const u8 us[] = {7, 6, 'U', 'S', ' ', 36, 8, 20},
			in[] = {7, 6, 'I', 'N', ' ', 36, 8, 20};
	memcpy(a->pad_ie, in, 8);
	a->pad_len = 8;
	scan(NULL);
	CHECK(!joinw("Big", "correct horse", false, true));
	GOOD(a, "5 GHz, India");
	osal_sleep_us(30000);
	scan(NULL);
	CHECKF(!memcmp(dv->regulatory.regd->alpha2, "IN", 2) && !fw.chans[2], "%.2s %d",
	       dv->regulatory.regd->alpha2, fw.chans[2]);
	wlan_leave(W);
	memcpy(a->pad_ie, us, 8);
	scan(NULL);
	CHECK(!joinw("Big", "correct horse", false, true));
	GOOD(a, "5 GHz, US");
	osal_sleep_us(30000);
	scan(NULL);
	look("Big", &k);
	CHECKF(k == 2 && fw.chans[2] == 16 && !fw.open6, "%d %d", k, fw.chans[2]);
	{ /* straight from there to its network on 6 GHz, which names another country, none, or the
	     same */
		struct wlan_join j = pw_join("Big", "correct horse", false, true);
		j.has_bssid = true;
		memcpy(j.bssid, b->bssid, 6);
		CHECKF(wlan_connect(W, &j) == -EPERM && W->state == WLAN_IDLE, "%d", W->state);
		memcpy(b->pad_ie, in, 8);
		b->pad_len = 8;
		CHECK(!joinw("Big", "correct horse", false, true));
		GOOD(a, "5 GHz, US");
		osal_sleep_us(30000);
		scan(NULL);
		CHECK(wlan_connect(W, &j) == -EPERM);
		memcpy(b->pad_ie, us, 8);
		CHECK(!joinw("Big", "correct horse", false, true));
		GOOD(a, "5 GHz, US");
		osal_sleep_us(30000);
		scan(NULL);
		CHECK(!wlan_connect(W, &j));
		GOOD(b, "over to 6 GHz, the same country");
		osal_sleep_us(30000);
		CHECK(!memcmp(dv->regulatory.regd->alpha2, "US", 2));
		scan(NULL);
	}
	wlan_leave(W);
	osal_sleep_us(30000);
	fw.chans[2] = 0;
	scan(NULL);
	CHECK(!fw.chans[2]);
	osal_sleep_us(500000);
	{
		struct wlan_join j = pw_join("Big", "correct horse", false, true);
		j.has_bssid = true;
		memcpy(j.bssid, b->bssid, 6);
		int e = wlan_connect(W, &j);
		CHECKF(e < 0, "%d", e);
	}
	down();
}

/* ---- power saving: between the beacons, and the card's own low power ---- */
static void nap_test(struct air_ap *a, const char *what, int level)
{
	struct rtw89_dev *d = W->hw.priv;
	wiphy_lock(W->hw.wiphy);
	rtw89_leave_lps(d);
	d->ps_mode = level == 2 ? RTW89_PS_MODE_PWR_GATED : RTW89_PS_MODE_NONE;
	wiphy_unlock(W->hw.wiphy);
	int l0 = fw.lps_n, w0 = mock.lows;
	wlan_ps(W, level > 0);
	if (!level) {
		osal_sleep_us(500000);
		CHECK(!fw.lps && !mock.low);
		both_ways(a, what);
		return;
	}
	CHECKF(UNTIL(fw.lps && (level < 2 || mock.low), 3000), "%s: %d %d\n%.2500s", what, fw.lps,
	       mock.low, osal_logbuf);
	both_ways(a, what);
	osal_sleep_us(5000000);
	CHECKF(W->state == WLAN_RUN && fw.lps_n >= l0 + 2 &&
		       (level == 2 ? mock.lows >= w0 + 2 : mock.lows == w0),
	       "%s: state %d, %d times, %d low", what, W->state, fw.lps_n - l0, mock.lows - w0);
	both_ways(a, what);
	CHECK(!mock.low_bad && !mock.fw_bad && !fw.tx_bad);
}

void t_power(void)
{
	if (!up())
		return;
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK),
		      *o = air_add("open", NULL, 6, 0, 0);
	scan(NULL);
	CHECK(!join("Home", "correct horse", NULL));
	CHECK(UNTIL(st == WLAN_RUN && a->ptk_on, 3000));
	both_ways(a, "awake");
	osal_sleep_us(500000);
	CHECK(!fw.lps && !mock.low);
	nap_test(a, "between the beacons", 1);
	nap_test(a, "low power", 2);
	fw.no_beacons = true;
	nap_test(a, "low power, no beacons from the card", 2);
	fw.no_beacons = false;
	nap_test(a, "awake again", 0);
	nap_test(a, "low power again", 2);
	/* key renewals, a search, much traffic, in low power */
	for (int i = 0; i < 4; i++) {
		UNTIL(mock.low, 3000);
		if (i & 1)
			air_rekey_pair(a);
		else
			air_rekey(a);
		osal_sleep_us(400000);
		both_ways(a, "after a renewal in low power");
	}
	CHECK(W->renewed[0] >= 2 && W->renewed[1] >= 2);
	for (int i = 0; i < 3; i++) {
		UNTIL(mock.low, 3000);
		scan(NULL);
		CHECK(st == WLAN_RUN);
		both_ways(a, "after a search");
	}
	{
		int n = a->rx_data;
		for (int i = 0; i < 3000; i++) {
			while (W->full)
				osal_sleep_us(200);
			wlan_send(W, frame(far_, 0x800, 1000, i));
			if (!(i % 100))
				osal_sleep_us(rnd(3000));
		}
		CHECKF(UNTIL(a->rx_data >= n + 3000, 5000), "%d", a->rx_data - n);
	}
	/* leaving, sent away, another network, switching off, an error of the firmware: at any
	 * moment of it */
	for (int i = 0; i < 30; i++) {
		if (st != WLAN_RUN) {
			scan(NULL);
			int e = join(i % 5 ? "Home" : "open", i % 5 ? "correct horse" : NULL, NULL);
			CHECKF(!e && UNTIL(st == WLAN_RUN, 3000), "%d %d", i, e);
		}
		UNTIL(rnd(2) ? mock.low : fw.lps, 1500);
		osal_sleep_us(rnd(120000));
		switch (i % 4) {
		case 0:
			wlan_leave(W);
			break;
		case 1:
			air_deauth(o->assoced ? o : a, 7, false);
			UNTIL(st == WLAN_IDLE, 2000);
			break;
		case 2: {
			wlan_down(W);
			CHECK(!mock.powered && !mock.low);
			static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
			CHECK(!wlan_up(W, &ev));
			break;
		}
		case 3:
			both_ways(o->assoced ? o : a, "going on");
			break;
		}
		CHECK(!mock.low_bad);
	}
	/* the card does not answer the wish to wake up, or not that it is awake: started anew and
	 * joined again, nobody has to do anything */
	wlan_down(W);
	{
		static struct keep K;
		static const struct keep_ops ops = {NULL, NULL, ev_rx, NULL, ev_scan};
		CHECK(!keep_up(&K, W, &ops));
		struct wlan_join j = {.ssid_len = 4, .has_pmk = true};
		memcpy(j.ssid, "Home", 4);
		wpa_psk("correct horse", 13, j.ssid, 4, j.pmk);
		CHECK(!keep_join(&K, &j));
		wlan_ps(W, true);
		for (int i = 0; i < 3; i++) {
			CHECKF(UNTIL(K.up && a->ptk_on && mock.low, 9000), "%d: %d %d %d\n%.2500s",
			       i, K.up, a->ptk_on, mock.low, osal_logbuf);
			int n = K.restarts;
			u64 t = osal_ns();
			if (i == 1)
				mock.no_leave_ack = 1;
			else
				mock.low_deaf = 1;
			CHECKF(UNTIL(K.restarts > n || i == 1, 30000), "%d", i);
			if (i == 1)
				osal_sleep_us(3000000);
			printf("silence of the card: %d restarts after %llu ms\n", K.restarts - n,
			       (osal_ns() - t) / 1000000);
			mock.no_leave_ack = mock.low_deaf = 0;
			CHECKF(UNTIL(K.up && a->ptk_on, 15000), "%d\n%.2500s", i, osal_logbuf);
			mock.low_bad = 0;
			fw.tx_bad = 0;
			mock.fw_bad = 0;
			both_ways(a, "after silence of the card");
		}
		keep_down(&K);
		osal_warnings = 0;
	}
	{
		static const struct wlan_events ev = {NULL, ev_scan, ev_state, ev_rx};
		CHECK(!wlan_up(W, &ev));
	}
	down();
}
/* ---- a connection that is kept ---- */
static struct keep K;
static volatile int links, unlinks, kscans;
static volatile bool klink;

static void k_link(void *a, bool up)
{
	klink = up;
	if (up)
		links++;
	else
		unlinks++;
}

static void k_scan(void *a, bool ab)
{
	kscans++;
}

static int kjoin(const char *ssid, const char *psk)
{
	struct wlan_join j = {.ssid_len = strlen(ssid)};
	memcpy(j.ssid, ssid, j.ssid_len);
	if (psk) {
		j.has_pmk = true;
		wpa_psk(psk, strlen(psk), j.ssid, j.ssid_len, j.pmk);
	}
	return keep_join(&K, &j);
}

void t_keep(void)
{
	static const struct keep_ops ops = {NULL, k_link, ev_rx, NULL, k_scan};
	int tr = mock.trace;
	live0 = osal_live;
	dma0 = osal_dma_live;
	user_mem_mark(0);
	mock_reset();
	mock.trace = tr;
	air_reset();
	shim_start();
	fw_start();
	memset(&P, 0, sizeof(P));
	P.vendor = 0x10ec;
	P.device = 0xc852;
	user_log_clear();
	links = unlinks = kscans = 0;
	klink = false;
	int r = shim_pci_driver_rtw89_8852ce_driver->probe(
		&P, shim_pci_driver_rtw89_8852ce_driver->id_table);
	CHECK(!r);
	if (r)
		return;
	W = hw_to_wlan((struct ieee80211_hw *)pci_get_drvdata(&P));
	CHECK(!keep_up(&K, W, &ops));
	struct air_ap *a = air_add("Home", "correct horse", 36, 1, AKM_PSK),
		      *b = air_add("Home", "correct horse", 11, 0, AKM_PSK),
		      *o = air_add("open", NULL, 6, 0, 0);
	/* join without a scan before; data */
	CHECK(!kjoin("Home", "correct horse"));
	CHECKF(UNTIL(klink && a->ptk_on, 5000), "%.2000s", osal_logbuf);
	both_ways(a, "kept");
	CHECK(links == 1 && !unlinks && !memcmp(W->bssid, a->bssid, 6));
	/* sent away: joined again by itself. The access point disappears: over to the other one */
	air_deauth(a, 7, false);
	CHECK(UNTIL(unlinks == 1, 500));
	CHECKF(UNTIL(klink && a->ptk_on, 5000), "%.2000s", osal_logbuf);
	both_ways(a, "after being sent away");
	a->silent = true;
	fw.tx_status = 1;
	CHECK(UNTIL(!klink, 9000));
	fw.tx_status = 0;
	CHECKF(UNTIL(klink && b->ptk_on, 9000), "%.2000s", osal_logbuf);
	both_ways(b, "the other access point");
	a->silent = false;
	/* nobody there for a while, then one comes back */
	b->silent = a->silent = true;
	fw.tx_status = 1;
	CHECK(UNTIL(!klink, 9000));
	fw.tx_status = 0;
	int s0 = kscans;
	osal_sleep_us(2500000);
	CHECKF(!klink && kscans > s0 && kscans < s0 + 6, "%d", kscans - s0);
	a->silent = b->silent = false;
	CHECKF(UNTIL(klink && (a->ptk_on || b->ptk_on), 14000), "%.2000s", osal_logbuf);
	/* the firmware fails while connected, while scanning and twice in a row: started anew and
	 * joined again, without anybody asking */
	for (int i = 0; i < 4; i++) {
		int n = K.restarts;
		if (i == 1) {
			wlan_scan(W, NULL, 0, WSCAN_6GHZ);
			osal_sleep_us(20000);
		}
		u32 e = i == 3 ? 0x2001 : 0x2000 + i;
		fw_error(e);
		CHECKF(UNTIL(K.restarts > n, 5000), "%d\n%.3000s", i, osal_logbuf);
		if (i == 2) {
			osal_sleep_us(30000);
			fw_error(0x2010);
		}
		CHECKF(UNTIL(klink && (a->ptk_on || b->ptk_on), 15000),
		       "error %d, state %d, restarts %d\n%.3000s", i, W->state, K.restarts,
		       osal_logbuf);
		both_ways(a->ptk_on ? a : b, "after an error of the firmware");
		osal_sleep_us(20000);
	}
	/* a small error that the card cures by itself */
	{
		int n = K.restarts;
		fw_error(MAC_AX_ERR_L0_ERR_CMAC0);
		osal_sleep_us(300000);
		CHECKF(klink && K.restarts == n, "%d %d\n%.2000s", klink, K.restarts - n,
		       osal_logbuf);
	}
	/* leaving wipes the key */
	CHECK(!zero(K.j.pmk, 32));
	keep_leave(&K);
	CHECK(!klink && zero(&K.j, sizeof(K.j)) && zero(&W->supp, sizeof(W->supp)) &&
	      zero(W->jn.pmk, 32) && W->state == WLAN_IDLE);
	osal_sleep_us(300000);
	CHECK(W->state == WLAN_IDLE);
	/* a wrong password: three tries, then an end, and nothing left of it */
	CHECK(!kjoin("Home", "wrong password"));
	CHECKF(UNTIL(!K.want, 40000), "tries %d fails %d", K.tries, K.keyfails);
	CHECK(!klink && K.why == WHY_KEYS && zero(&K.j, sizeof(K.j)) &&
	      zero(&W->supp, sizeof(W->supp)) && strstr(osal_logbuf, "does not fit"));
	CHECK(!kjoin("open", NULL));
	CHECK(UNTIL(klink, 5000));
	both_ways(o, "open network");
	CHECK(!kjoin("Home", "correct horse") && UNTIL(!klink, 500) &&
	      UNTIL(klink && (a->ptk_on || b->ptk_on), 5000));
	{
		u8 pm[32];
		wpa_psk("correct horse", 13, (const u8 *)"Home", 4, pm);
		bool found = false;
		for (size_t i = 0; i + 8 < strlen(osal_logbuf); i++)
			if (!memcmp(osal_logbuf + i, "correct horse", 8))
				found = true;
		CHECK(!found);
	}
	fw.tx_bad = 0;
	keep_down(&K);
	CHECK(zero(&K.j, sizeof(K.j)) && !klink && !mock.powered);
	shim_pci_driver_rtw89_8852ce_driver->remove(&P);
	shim_devres_release(&P.dev);
	shim_stop();
	fw_stop();
	if (osal_live > live0)
		user_mem_mark(1);
	if (osal_dma_live > dma0)
		user_dma_left(osal_dma_live - dma0);
	CHECKF(osal_live == live0 && osal_dma_live == dma0, "%ld, %ld left", osal_live - live0,
	       osal_dma_live - dma0);
}

/* ---- the second hardware step: open, start, listen, scan, close ---- */
extern int portable_again;
static volatile int nlink, nrx, nroom;
static u8 nlast[2400];
static u32 nlen;

void net_link(int up)
{
	nlink = up;
}

void (*nat_rx_hook)(const void *, unsigned);

void net_rx(const void *f, unsigned n)
{
	if (nat_rx_hook) {
		nat_rx_hook(f, n);
		return;
	}
	nlen = n;
	memcpy(nlast, f, min_t(u32, n, 2400));
	nrx++;
}

void net_room(void)
{
	nroom++;
}

void t_step(void)
{
	for (int round = 0; round < 6;
	     round++) { /* 1: interrupts never come; 2: only the first few; 3: the start fails in
			   the firmware; 4: the card vanishes; 5: closed without a start */
		portable_again = 1;
		live0 = osal_live;
		dma0 = osal_dma_live;
		user_mem_mark(0);
		mock_reset();
		air_reset();
		shim_start();
		fw_start();
		user_log_clear();
		struct air_ap *a = air_add("Home", "correct horse", 44, 1, AKM_PSK),
			      *b = air_add("open one", NULL, 6, 0, 0),
			      *h = air_add("secret", "battery staple", 1, 0, AKM_PSK);
		h->hidden = true;
		fw.no_irq = round == 1;
		CHECK(portable_start() == -EINVAL && portable_scan(1) == -EINVAL &&
		      portable_close() == -EINVAL);
		CHECK(portable_open(NULL) == 0 && !mock.powered);
		long w = mock.writes;
		portable_again = 0;
		CHECK(portable_open(NULL) == -EBUSY && mock.writes == w);
		portable_again = 1;
		if (round == 5) {
			CHECK(portable_scan(2) == -EINVAL);
			goto close;
		}
		if (round == 3)
			mock.break_fw = 1;
		int r = portable_start();
		if (round == 3) {
			CHECK(r < 0 && !mock.powered);
			goto close;
		}
		CHECKF(!r, "%d\n%.2000s", r, osal_logbuf);
		printf("round %d: start takes %ld writes\n", round, mock.writes - w);
		if (round == 2) {
			UNTIL(fw.irqs > 3, 200);
			fw.no_irq = true;
		}
		CHECK(portable_scan(1) == 0);
		CHECKF(fw.probes == 0 && !b->probes && fw.chans[0] == 13 && !fw.chans[1] &&
			       !fw.chans[2] && fw.shortest >= 110,
		       "probes %d, channels %d %d %d, %d", fw.probes, fw.chans[0], fw.chans[1],
		       fw.chans[2], fw.shortest);
		CHECK(strstr(osal_logbuf, "open one") &&
		      (round == 1 || round == 2 || strstr(osal_logbuf, "(hidden)")) &&
		      !strstr(osal_logbuf, "Home") &&
		      !fw.tx_frames); /* late looks: the frame of the first channel can come before
					 the message that the card is there */
		if (round == 4) {
			mock.dead = 1;
			CHECK(portable_scan(2) != 0);
		} else {
			CHECKF(portable_scan(2) == 0, "%.3000s", osal_logbuf);
			CHECKF(fw.probes > 0 && fw.chans[1] >= 20 && !fw.chans[2] && !fw.open5 &&
				       strstr(osal_logbuf, "Home"),
			       "%d %d %d %d", fw.probes, fw.chans[1], fw.chans[2], fw.open5);
		}
		if (round == 1)
			CHECK(shim_irq.irqs == 0 && shim_irq.looks > 5 && shim_irq.found > 5);
		if (round == 0) {
			CHECKF(shim_irq.irqs > 10, "%ld", shim_irq.irqs);
		}
	close:
		r = portable_close();
		if (round != 4)
			CHECKF(!r && !mock.powered && !fw.tx_bad && (round == 3 || !mock.fw_bad) &&
				       !mock.unknown_dma && !osal_warnings,
			       "round %d: %d, on %d, bad %d %d %d, %ld warnings\n%.3000s", round, r,
			       mock.powered, fw.tx_bad, mock.fw_bad, mock.unknown_dma,
			       osal_warnings, osal_logbuf);
		else
			CHECK(r == -EIO);
		CHECK(!user_master && !user_enabled);
		if (!round)
			printf("%s", osal_logbuf);
		shim_stop();
		fw_stop();
		CHECKF(osal_live == live0 && osal_dma_live == dma0, "round %d: %ld, %ld left",
		       round, osal_live - live0, osal_dma_live - dma0);
		if (osal_live > live0)
			user_mem_mark(1);
	}
	portable_again = 0;
}

static void deep(void *x)
{
	*(int *)x = portable_open(NULL) || portable_start() || portable_scan(1) ||
		    portable_scan(2) || portable_close();
}

static void deep1(void *x)
{
	*(int *)x = portable_probe(NULL);
}

/* the threads as in the kernel, where a stack has 16 KB */
void t_stack(void)
{
	int r = -1, tr = mock.trace;
	portable_again = 1;
	mock_reset();
	mock.trace = tr;
	air_reset();
	shim_start();
	fw_start();
	air_add("Home", "correct horse", 36, 1, AKM_PSK);
	osal_thread_join(osal_thread_start(deep1, &r, "probe step"));
	CHECK(!r);
	mock_revive();
	osal_thread_join(osal_thread_start(deep, &r, "second step"));
	CHECK(!r);
	shim_stop();
	fw_stop();
	portable_again = 0;
	user_stack_report();
}

void t_net(void)
{
	int n;
	struct wlan_net x;
	if (!up())
		return;
	struct air_ap *open = air_add("open", NULL, 6, 0, 0),
		      *a2 = air_add("Home", "correct horse", 11, 0, AKM_PSK),
		      *a5 = air_add("Home", "correct horse", 36, 1, AKM_PSK),
		      *hid = air_add("secret", "battery staple", 1, 0, AKM_PSK_SHA256);
	hid->hidden = true;
	/* scan */
	scan(NULL);
	CHECK(wlan_networks(W, NULL, NULL) == 4);
	x = look("Home", &n);
	CHECKF(n == 2, "%d", n);
	CHECK(x.has_rsn && x.rsn.akm == RSNBIT(AKM_PSK) && x.privacy && x.wmm && x.ht);
	look("secret", &n);
	CHECK(n == 0);
	x = look("open", &n);
	CHECK(n == 1 && !x.has_rsn && !x.privacy && x.freq == 2437 && x.signal < -20 &&
	      x.signal > -90);
	CHECK(a2->probes > 0);
	scan("secret");
	x = look("secret", &n);
	CHECK(n == 1 && x.freq == 2412);
	CHECK(join("nobody", NULL, NULL) == -ENOENT);
	CHECK(join("Home", NULL, NULL) == -EACCES);
	CHECK(join("open", "password", NULL) == -EPROTONOSUPPORT);
	/* join, 5 GHz is taken first */
	CHECK(join("Home", "correct horse", NULL) == 0);
	CHECKF(UNTIL(st == WLAN_RUN, 3000), "state %d why %d code %u\n%.3000s", st, why, code,
	       osal_logbuf);
	CHECK(!memcmp(W->bssid, a5->bssid, 6) && W->port);
	UNTIL(a5->ptk_on, 500);
	CHECK(a5->ptk_on);
	CHECKF(W->vif->bss_conf.chanreq.oper.width == NL80211_CHAN_WIDTH_80 &&
		       W->vif->bss_conf.chanreq.oper.center_freq1 == 5210,
	       "%d %d", W->vif->bss_conf.chanreq.oper.width,
	       W->vif->bss_conf.chanreq.oper.center_freq1);
	CHECK(W->sta->deflink.vht_cap.vht_supported && W->sta->deflink.rx_nss == 2 &&
	      W->sta->deflink.bandwidth == IEEE80211_STA_RX_BW_80 && W->wme);
	both_ways(a5, "WPA2 5 GHz");
	air_rekey(a5);
	CHECK(UNTIL(a5->m_stage == 5, 500));
	both_ways(a5, "after a new group key");
	scan(NULL);
	CHECK(st == WLAN_RUN);
	both_ways(a5, "after a scan while connected");
	t_damaged(a5);
	both_ways(a5, "after damaged frames");
	scan(NULL);
	scan("secret");
	/* to the other access point, open network, hidden network */
	CHECK(join("Home", "correct horse", a2->bssid) == 0);
	CHECK(a5->deauths == 1);
	CHECKF(UNTIL(st == WLAN_RUN && a2->ptk_on, 3000), "%.3000s", osal_logbuf);
	both_ways(a2, "WPA2 2.4 GHz");
	CHECK(join("open", NULL, NULL) == 0);
	CHECKF(UNTIL(st == WLAN_RUN, 3000), "%.3000s", osal_logbuf);
	both_ways(open, "open");
	wlan_leave(W);
	CHECK(st == WLAN_IDLE && open->deauths == 1);
	CHECK(join("secret", "battery staple", NULL) == 0);
	CHECKF(UNTIL(st == WLAN_RUN && hid->ptk_on, 3000), "%.3000s", osal_logbuf);
	both_ways(hid, "WPA2 SHA-256");
	/* sent away; then what goes wrong while joining */
	air_deauth(hid, 7, false);
	CHECK(UNTIL(gone, 500));
	CHECK(st == WLAN_IDLE && why == WHY_SENT_AWAY && code == 7);
	CHECK(wlan_send(W, frame(far_, 0x800, 50, 0)) == -ENETDOWN);
	CHECK(join("Home", "wrong password", a2->bssid) == 0);
	CHECKF(UNTIL(gone, 12000), "state %d", st);
	CHECKF(why == WHY_KEYS, "why %d", why);
	a2->auth_status = 17;
	CHECK(join("Home", "correct horse", a2->bssid) == 0);
	CHECK(UNTIL(gone, 1000) && why == WHY_AUTH_REFUSED && code == 17);
	a2->auth_status = 0;
	a2->assoc_status = 12;
	CHECK(join("Home", "correct horse", a2->bssid) == 0);
	CHECK(UNTIL(gone, 1000) && why == WHY_ASSOC_REFUSED && code == 12);
	a2->assoc_status = 0;
	a2->deaf = true;
	CHECK(join("Home", "correct horse", a2->bssid) == 0);
	CHECK(UNTIL(gone, 3000) && why == WHY_NO_ANSWER);
	a2->deaf = false;
	a2->drop_first = true;
	CHECK(join("Home", "correct horse", a2->bssid) == 0);
	CHECK(UNTIL(st == WLAN_RUN && a2->ptk_on, 3000));
	both_ways(a2, "after a lost first frame");
	/* the access point disappears */
	a2->silent = true;
	fw.tx_status = 1;
	CHECKF(UNTIL(gone, 9000), "state %d probes %d", st, W->probes);
	CHECK(why == WHY_LOST);
	fw.tx_status = 0;
	a2->silent = false;
	user_log_clear();
	{
		int r = join("Home", "correct horse", a5->bssid);
		CHECKF(!r, "%d", r);
	}
	CHECKF(UNTIL(st == WLAN_RUN && a5->ptk_on, 3000),
	       "state %d why %d code %u, there: authed %d assoced %d stage %d ptk %d\n%.2000s", st,
	       why, code, a5->authed, a5->assoced, a5->m_stage, a5->ptk_on, osal_logbuf);
	if (st == WLAN_RUN)
		both_ways(a5, "once more");
	down();
}
