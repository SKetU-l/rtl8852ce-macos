// SPDX-License-Identifier: GPL-2.0-only
/* The key handshakes: against a recorded real one, against an access point of our own, and against
 * damaged and hostile frames. */
#include "test.h"
#include "../src/wlan/crypto.h"
#include "../src/wlan/supp.h"
#include "induction.h"
#include "ap.h"
static u8 fixed_nonce[32];

static void hook(void *p, size_t n)
{
	memcpy(p, fixed_nonce, min_t(size_t, n, 32));
}

static u32 rnd(void)
{
	static u32 s = 12345;
	s ^= s << 13;
	s ^= s >> 17;
	s ^= s << 5;
	return s;
}

#define EQ(a, b) CHECK((a) && !strcmp_(a, b))

static int strcmp_(const char *a, const char *b)
{
	while (*a && *a == *b)
		a++, b++;
	return *a - *b;
}

/* in a buffer of exactly the right size, so that the sanitizer sees every byte read too far */
static const char *rx(struct supp *s, const u8 *f, size_t n, struct supp_out *o)
{
	u8 *h = osal_alloc(n ? n : 1);
	memcpy(h, f, n);
	const char *r = supp_rx(s, h, n, o);
	osal_free(h);
	return r;
}

/* The recorded station writes EAPOL version 2 and key length 16 where we, like wpa_supplicant,
 * write 1 and 0. With these two fields as it has them, and signed again with the key that we worked
 * out, our reply must be its frame, signature and all. */
static int as_recorded(const struct supp_out *o, const u8 *ptk, const u8 *cap, size_t n)
{
	u8 f[512], m[20];
	struct wbuf b = {f, n};
	if (o->reply_len != n)
		return 0;
	memcpy(f, o->reply, n);
	f[0] = 2;
	f[8] = 16;
	memset(f + 81, 0, 16);
	hmac_sha1_v(ptk, 16, &b, 1, m);
	memcpy(f + 81, m, 16);
	return !memcmp(f, cap, n);
}

static void t_capture(void)
{
	static struct supp s;
	static struct supp_out o;
	struct wlan_elems e;
	struct rsn_info r;
	const char *m;
	wlan_elems(cap_beacon + 36, sizeof(cap_beacon) - 36, &e);
	CHECK(e.whole && e.ssid.n == 7 && !memcmp(e.ssid.d, "Coherer", 7) && e.rates.n == 8 &&
	      e.xrates.n == 4 && e.ds.d[0] == 1 && e.wpa.d && !e.wmm.d && !e.ht_cap.d);
	CHECK(rsn_parse(e.rsn.d, e.rsn.n, &r) && r.group == CIPHER_TKIP &&
	      (r.pairwise & RSNBIT(CIPHER_CCMP)) && r.akm == RSNBIT(AKM_PSK) &&
	      !(r.caps & RSN_MFPC));
	memset(&s, 0, sizeof(s));
	wpa_psk("Induction", 9, e.ssid.d, e.ssid.n, s.pmk);
	memcpy(s.aa, cap_beacon + 16, 6);
	memcpy(s.spa, cap_eapol1 + 4, 6);
	s.akm = AKM_PSK;
	s.group_tkip = true;
	memcpy(s.ap_rsn, e.rsn.d - 2, e.rsn.n + 2);
	s.ap_rsn_len = e.rsn.n + 2;
	s.own_len = cap_eapol2[32 + 98];
	memcpy(s.own_rsn, cap_eapol2 + 32 + 99, s.own_len);
	memcpy(fixed_nonce, cap_eapol2 + 32 + 17, 32);
	supp_random_hook = hook;
	supp_start(&s);
	m = rx(&s, cap_eapol1 + 32, sizeof(cap_eapol1) - 32, &o);
	CHECKF(!m, "%s", m);
	CHECK(as_recorded(&o, s.tptk, cap_eapol2 + 32, sizeof(cap_eapol2) - 32));
	m = rx(&s, cap_eapol3 + 32, sizeof(cap_eapol3) - 32, &o);
	CHECKF(!m, "%s", m);
	CHECK(as_recorded(&o, s.ptk, cap_eapol4 + 32, sizeof(cap_eapol4) - 32));
	CHECK(o.done && o.set_ptk && o.set_gtk && !o.fail && o.gtk.len == 32 && o.gtk.idx);
	printf("recorded handshake: keys and signatures equal the real station's\n");
	supp_random_hook = NULL;
}
static struct supp S;
static struct ap A;

static void fresh(u8 akm, bool mfp)
{
	ap_init(&A, akm, mfp);
	memset(&S, 0, sizeof(S));
	memcpy(S.aa, A.aa, 6);
	memcpy(S.spa, A.spa, 6);
	memcpy(S.pmk, A.pmk, 32);
	S.akm = akm;
	S.mfp = mfp;
	S.own_len = supp_rsn_make(S.own_rsn, akm, mfp, NULL);
	S.ap_rsn_len = A.rsn_len;
	memcpy(S.ap_rsn, A.rsn, A.rsn_len);
	supp_start(&S);
	CHECK(S.own_rsn[1] == S.own_len - 2);
	{
		struct rsn_info r;
		CHECK(rsn_parse(S.own_rsn + 2, S.own_rsn[1], &r) && r.akm == RSNBIT(akm) &&
		      r.pairwise == RSNBIT(4) && !!(r.caps & RSN_MFPC) == mfp);
	}
}

static void t_own(u8 akm, bool mfp)
{
	static struct supp_out o, o2;
	static u8 f[600], m3[600];
	size_t n, n3;
	const char *m;
	fresh(akm, mfp);
	n = ap_msg1(&A, f);
	m = rx(&S, f, n, &o);
	CHECKF(!m, "%s", m);
	CHECK(ap_rx(&A, o.reply, o.reply_len) == 2 && !o.set_ptk && !o.set_gtk && !o.done);
	n3 = ap_msg3(&A, m3);
	m = rx(&S, m3, n3, &o);
	CHECKF(!m, "%s", m);
	CHECK(ap_rx(&A, o.reply, o.reply_len) == 4 && o.set_ptk && o.set_gtk && o.done &&
	      o.set_igtk == mfp && !memcmp(o.ptk.tk, A.ptk + 32, 16) &&
	      !memcmp(o.gtk.tk, A.gtk, 16) && o.gtk.idx == A.gtk_idx &&
	      !memcmp(o.gtk.rsc, A.rsc, 6));
	if (mfp)
		CHECK(!memcmp(o.igtk.tk, A.igtk, 16) && o.igtk.idx == 4);
	/* the same frame again: ignored; message 3 sent again (new counter, same keys): answered,
	 * but no key is set again (KRACK) */
	EQ(rx(&S, m3, n3, &o), "an old frame again");
	n = ap_msg3(&A, f);
	m = rx(&S, f, n, &o);
	CHECKF(!m, "%s", m);
	CHECK(ap_rx(&A, o.reply, o.reply_len) == 4 && !o.set_ptk && !o.set_gtk && !o.set_igtk);
	/* group handshake: new key, then the same key again */
	A.gtk_idx = 3 - A.gtk_idx;
	A.gtk[3] ^= 0x55;
	n = ap_group(&A, f);
	m = rx(&S, f, n, &o);
	CHECKF(!m, "%s", m);
	CHECK(ap_rx(&A, o.reply, o.reply_len) == 6 && o.set_gtk && !o.set_ptk &&
	      !memcmp(o.gtk.tk, A.gtk, 16));
	n = ap_group(&A, f);
	CHECK(!rx(&S, f, n, &o) && !o.set_gtk && o.reply_len);
	/* a forged message 1 in between must not disturb the running keys; a new 4-way handshake
	 * makes new ones */
	{
		u8 g[200];
		n = ap_msg1(&A, g);
		g[20] ^= 1;
		CHECK(!rx(&S, g, n, &o) && !o.set_ptk);
		n = ap_group(&A, f);
		CHECK(!rx(&S, f, n, &o));
	}
	n = ap_msg1(&A, f);
	CHECK(!rx(&S, f, n, &o) && ap_rx(&A, o.reply, o.reply_len) == 2);
	n = ap_msg3(&A, f);
	CHECK(!rx(&S, f, n, &o) && o.set_ptk && !o.set_gtk && ap_rx(&A, o.reply, o.reply_len) == 4);
	/* message 1 twice, then message 3 for the second */
	fresh(akm, mfp);
	n = ap_msg1(&A, f);
	rx(&S, f, n, &o);
	n = ap_msg1(&A, f);
	CHECK(!rx(&S, f, n, &o2) && !memcmp(o.reply + 17, o2.reply + 17, 32));
	CHECK(ap_rx(&A, o2.reply, o2.reply_len) == 2);
	n = ap_msg3(&A, f);
	CHECK(!rx(&S, f, n, &o) && o.done);
	/* wrong password: message 3 never fits */
	fresh(akm, mfp);
	S.pmk[0] ^= 1;
	n = ap_msg1(&A, f);
	rx(&S, f, n, &o);
	CHECK(ap_rx(&A, o.reply, o.reply_len) == -1);
	ap_force(&A, o.reply);
	n = ap_msg3(&A, f);
	EQ(rx(&S, f, n, &o), "wrong signature");
	/* the beacon was forged: its RSN element differs from the signed one */
	fresh(akm, mfp);
	S.ap_rsn[S.ap_rsn_len - 1] ^= 1;
	n = ap_msg1(&A, f);
	rx(&S, f, n, &o);
	ap_rx(&A, o.reply, o.reply_len);
	n = ap_msg3(&A, f);
	CHECK(rx(&S, f, n, &o) && o.fail == 17 && !o.set_ptk && !o.set_gtk && !o.done &&
	      !o.reply_len);
	/* signed, but nonsense inside */
	for (int bad = 1; bad <= 7; bad++) {
		if (!mfp && bad == 7)
			continue;
		fresh(akm, mfp);
		n = ap_msg1(&A, f);
		rx(&S, f, n, &o);
		ap_rx(&A, o.reply, o.reply_len);
		A.bad = bad;
		n = ap_msg3(&A, f);
		m = rx(&S, f, n, &o);
		CHECKF(m && !o.set_ptk && !o.set_gtk && !o.set_igtk && !o.done, "bad %d", bad);
	}
}

/* every cut, every flipped bit, and random damage: never a key, never a read outside, never a stop
 * of the running connection */
static void t_damage(void)
{
	static struct supp_out o;
	static u8 m1[600], m3[600], g[600];
	static struct supp keep;
	size_t n1, n3;
	int accepted = 0;
	fresh(AKM_PSK, false);
	n1 = ap_msg1(&A, m1);
	rx(&S, m1, n1, &o);
	ap_rx(&A, o.reply, o.reply_len);
	n3 = ap_msg3(&A, m3);
	keep = S;
	for (size_t i = 0; i < n3; i++) {
		S = keep;
		CHECK(rx(&S, m3, i, &o) && !o.set_ptk && !o.set_gtk && !o.fail);
		S = keep;
		CHECK(rx(&S, m1, min(i, n1 - 1), &o));
	}
	for (size_t i = 0; i < n3 * 8; i++) {
		memcpy(g, m3, n3);
		g[i / 8] ^= 1 << i % 8;
		S = keep;
		if (!rx(&S, g, n3, &o) || o.set_ptk || o.set_gtk || o.fail) {
			accepted++;
			if (i / 8)
				printf("bit %zu of byte %zu\n", i % 8, i / 8);
		}
	}
	CHECK(!accepted);
	for (int r = 0; r < 200000; r++) {
		size_t n;
		if (r & 1) {
			n = rnd() % 300;
			for (size_t i = 0; i < n; i++)
				g[i] = rnd();
			if (n > 6) {
				g[1] = 3;
				g[2] = 0;
				g[3] = r & 2 ? n - 4 : rnd();
				g[4] = 2;
				if (r & 4) {
					g[6] = (g[6] & ~7) | 2;
				}
			}
		} else {
			n = n3;
			memcpy(g, m3, n3);
			for (int k = rnd() % 6; k >= 0; k--)
				g[rnd() % n] = rnd();
		}
		if (n == n3 && !memcmp(g, m3, n))
			continue;
		S = keep;
		rx(&S, g, n, &o);
		if (o.set_ptk || o.set_gtk || o.fail)
			accepted++;
	}
	CHECKF(!accepted, "%d", accepted);
	S = keep;
	CHECK(!rx(&S, m3, n3, &o) && o.done);
	for (int r = 0; r < 300000; r++) {
		u8 b[80];
		size_t n = rnd() % 70;
		struct wlan_elems e;
		struct rsn_info i;
		for (size_t k = 0; k < n; k++)
			b[k] = rnd() % 3 ? rnd() % 60 : rnd();
		if (n > 1 && r & 1)
			b[0] = "\x30\xff\xdd\x2d\x3d\xff\x01\x00"[r / 2 % 8];
		if (n > 2 && b[0] == 0xff)
			b[2] = 35 + rnd() % 3;
		if (n > 3)
			b[1] = rnd() % n;
		u8 *h = osal_alloc(n ? n : 1);
		memcpy(h, b, n);
		wlan_elems(h, n, &e);
		rsn_parse(h, n, &i);
		if (e.rsn.d)
			rsn_parse(e.rsn.d, e.rsn.n, &i);
		osal_free(h);
	}
	{
		struct rsn_info i;
		static const u8 a[] = {1,    0, 0,    0xf, 0xac, 4, 2, 0,   0,    0xf,
				       0xac, 4, 0,    0xf, 0xac, 8, 1, 0,   0,    0xf,
				       0xac, 2, 0xc0, 0,   0,    0, 0, 0xf, 0xac, 6};
		CHECK(rsn_parse(a, sizeof(a), &i) && i.group_mgmt == 6 && i.caps == 0xc0 &&
		      i.pairwise == (RSNBIT(4) | RSNBIT(8)));
		int good = 0;
		for (size_t k = 0; k <= sizeof(a); k++)
			good += rsn_parse(a, k, &i);
		CHECKF(good == 7, "%d", good);
		static const u8 z[] = {1, 0, 0, 0xf, 0xac, 4, 0xff, 0xff, 0, 0xf, 0xac, 4};
		CHECK(!rsn_parse(z, sizeof(z), &i));
	}
}

void t_supp(void)
{
	t_capture();
	t_own(AKM_PSK, false);
	t_own(AKM_PSK, true);
	t_own(AKM_PSK_SHA256, true);
	t_own(AKM_SAE, true);
	t_damage();
}
