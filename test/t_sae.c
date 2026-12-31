/*
 * hostapd / wpa_supplicant module tests: SAE
 * Copyright (c) 2014-2019, Jouni Malinen <j@w1.fi>
 *
 * This software may be distributed under the terms of the BSD license.
 * See src/wlan/LICENSE.hostap for more details.
 *
 * The vectors (IEEE Std 802.11-2020, Annex J.10) come from hostap's common_module_tests.c; the
 * rest: our two sides against each other, and damage.
 */
#include "test.h"
#include "../src/wlan/crypto.h"
#include "../src/wlan/sae.h"
#include "../src/bearssl/inner.h"
static const u8 local_rand[] = {0x99, 0x24, 0x65, 0xfd, 0x3d, 0xaa, 0x3c, 0x60, 0xaa, 0x65, 0x65,
				0xb7, 0xf6, 0x2a, 0x2a, 0x7f, 0x2e, 0x12, 0xdd, 0x12, 0xf1, 0x98,
				0xfa, 0xf4, 0xfb, 0xed, 0x89, 0xd7, 0xff, 0x1a, 0xce, 0x94};
static const u8 local_mask[] = {0x95, 0x07, 0xa9, 0x0f, 0x77, 0x7a, 0x04, 0x4d, 0x6a, 0x08, 0x30,
				0xb9, 0x1e, 0xa3, 0xd5, 0xdd, 0x70, 0xbe, 0xce, 0x44, 0xe1, 0xac,
				0xff, 0xb8, 0x69, 0x83, 0xb5, 0xe1, 0xbf, 0x9f, 0xb3, 0x22};
static const u8 local_commit[] = {
	0x13, 0x00, 0x2e, 0x2c, 0x0f, 0x0d, 0xb5, 0x24, 0x40, 0xad, 0x14, 0x6d, 0x96, 0x71,
	0x14, 0xce, 0x00, 0x5c, 0xe1, 0xea, 0xb0, 0xaa, 0x2c, 0x2e, 0x5c, 0x28, 0x71, 0xb7,
	0x74, 0xf6, 0xc2, 0x57, 0x5c, 0x65, 0xd5, 0xad, 0x9e, 0x00, 0x82, 0x97, 0x07, 0xaa,
	0x36, 0xba, 0x8b, 0x85, 0x97, 0x38, 0xfc, 0x96, 0x1d, 0x08, 0x24, 0x35, 0x05, 0xf4,
	0x7c, 0x03, 0x53, 0x76, 0xd7, 0xac, 0x4b, 0xc8, 0xd7, 0xb9, 0x50, 0x83, 0xbf, 0x43,
	0x82, 0x7d, 0x0f, 0xc3, 0x1e, 0xd7, 0x78, 0xdd, 0x36, 0x71, 0xfd, 0x21, 0xa4, 0x6d,
	0x10, 0x91, 0xd6, 0x4b, 0x6f, 0x9a, 0x1e, 0x12, 0x72, 0x62, 0x13, 0x25, 0xdb, 0xe1};
static const u8 peer_commit[] = {
	0x13, 0x00, 0x59, 0x1b, 0x96, 0xf3, 0x39, 0x7f, 0xb9, 0x45, 0x10, 0x08, 0x48, 0xe7,
	0xb5, 0x50, 0x54, 0x3b, 0x67, 0x20, 0xd8, 0x83, 0x37, 0xee, 0x93, 0xfc, 0x49, 0xfd,
	0x6d, 0xf7, 0xe0, 0x8b, 0x52, 0x23, 0xe7, 0x1b, 0x9b, 0xb0, 0x48, 0xd3, 0x87, 0x3f,
	0x20, 0x55, 0x69, 0x53, 0xa9, 0x6c, 0x91, 0x53, 0x6f, 0xd8, 0xee, 0x6c, 0xa9, 0xb4,
	0xa6, 0x8a, 0x14, 0x8b, 0x05, 0x6a, 0x90, 0x9b, 0xe0, 0x3e, 0x83, 0xae, 0x20, 0x8f,
	0x60, 0xf8, 0xef, 0x55, 0x37, 0x85, 0x80, 0x74, 0xdb, 0x06, 0x68, 0x70, 0x32, 0x39,
	0x98, 0x62, 0x99, 0x9b, 0x51, 0x1e, 0x0a, 0x15, 0x52, 0xa5, 0xfe, 0xa3, 0x17, 0xc2};
static const u8 kck[] = {0x1e, 0x73, 0x3f, 0x6d, 0x9b, 0xd5, 0x32, 0x56, 0x28, 0x73, 0x04,
			 0x33, 0x88, 0x31, 0xb0, 0x9a, 0x39, 0x40, 0x6d, 0x12, 0x10, 0x17,
			 0x07, 0x3a, 0x5c, 0x30, 0xdb, 0x36, 0xf3, 0x6c, 0xb8, 0x1a};
static const u8 pmk[] = {0x4e, 0x4d, 0xfa, 0xb1, 0xa2, 0xdd, 0x8a, 0xc1, 0xa9, 0x17, 0x90,
			 0xf9, 0x53, 0xfa, 0xaa, 0x45, 0x2a, 0xe5, 0xc6, 0x87, 0x3a, 0xb7,
			 0x5b, 0x63, 0x60, 0x5b, 0xa6, 0x63, 0xf8, 0xa7, 0xfe, 0x59};
static const u8 pmkid[] = {0x87, 0x47, 0xa6, 0x00, 0xee, 0xa3, 0xf9, 0xf2,
			   0x24, 0x75, 0xdf, 0x58, 0xca, 0x1e, 0x54, 0x98};
static const u8 pwe_19_x[] = {0xc9, 0x30, 0x49, 0xb9, 0xe6, 0x40, 0x00, 0xf8, 0x48, 0x20, 0x16,
			      0x49, 0xe9, 0x99, 0xf2, 0xb5, 0xc2, 0x2d, 0xea, 0x69, 0xb5, 0x63,
			      0x2c, 0x9d, 0xf4, 0xd6, 0x33, 0xb8, 0xaa, 0x1f, 0x6c, 0x1e};
static const u8 pwe_19_y[] = {0x73, 0x63, 0x4e, 0x94, 0xb5, 0x3d, 0x82, 0xe7, 0x38, 0x3a, 0x8d,
			      0x25, 0x81, 0x99, 0xd9, 0xdc, 0x1a, 0x5e, 0xe8, 0x26, 0x9d, 0x06,
			      0x03, 0x82, 0xcc, 0xbf, 0x33, 0xe6, 0x14, 0xff, 0x59, 0xa0};

static const u8 addr1[6] = {0x4d, 0x3f, 0x2f, 0xff, 0xe3, 0x87},
		addr2[6] = {0xa5, 0xd8, 0xaa, 0x95, 0x8e, 0x3c},
		addr1b[6] = {0x00, 0x09, 0x5b, 0x66, 0xec, 0x1e},
		addr2b[6] = {0x00, 0x0b, 0x6b, 0xd9, 0x02, 0x46};
static u32 R;

static u32 rnd(u32 n)
{
	R = R * 1664525 + 1013904223;
	return (R >> 8) % n;
}

/* in a buffer of exactly the right size */
static u16 parse(struct sae *s, const u8 *d, size_t n)
{
	u8 *h = osal_alloc(n ? n : 1);
	memcpy(h, d, n);
	u16 r = sae_parse_commit(s, h, n);
	osal_free(h);
	return r;
}

static int confirm(struct sae *s, const u8 *d, size_t n)
{
	u8 *h = osal_alloc(n ? n : 1);
	memcpy(h, d, n);
	int r = sae_check_confirm(s, h, n);
	osal_free(h);
	return r;
}

static bool zero32(const u8 *p)
{
	u8 x = 0;
	for (int i = 0; i < 32; i++)
		x |= p[i];
	return !x;
}

/* both sides; true: they agree on the keys */
static bool run(const char *pa, const char *pb, bool h2e, struct sae *a, struct sae *b)
{
	u8 pta[65], ptb[65], c[SAE_COMMIT_MAX], x[SAE_CONFIRM_LEN];
	size_t n;
	if (h2e) {
		CHECK(!sae_derive_pt((u8 *)"net", 3, (u8 *)pa, strlen(pa), NULL, pta) &&
		      !sae_derive_pt((u8 *)"net", 3, (u8 *)pb, strlen(pb), NULL, ptb));
	}
	CHECK(!sae_prepare_commit(a, addr1, addr2, (u8 *)pa, strlen(pa), h2e ? pta : NULL) &&
	      !sae_prepare_commit(b, addr2, addr1, (u8 *)pb, strlen(pb), h2e ? ptb : NULL));
	n = sae_write_commit(a, NULL, 0, c);
	CHECK(n == SAE_COMMIT_LEN && !parse(b, c, n));
	n = sae_write_commit(b, NULL, 0, c);
	CHECK(!parse(a, c, n));
	CHECK(!sae_process_commit(a) && !sae_process_commit(b));
	CHECK(sae_write_confirm(a, x) == SAE_CONFIRM_LEN);
	int r = confirm(b, x, sizeof(x));
	sae_write_confirm(b, x);
	CHECK(confirm(a, x, sizeof(x)) == r);
	CHECK(!memcmp(a->pmkid, b->pmkid, 16));
	return !r && !memcmp(a->pmk, b->pmk, 32);
}

void t_sae(void)
{
	static struct sae s, t;
	u8 c[SAE_COMMIT_MAX], g[SAE_COMMIT_MAX + 8], pt[65], pwe[65];
	u64 t0;
	R = 77;
	CHECK(!sae_prepare_commit(&s, addr1, addr2, (u8 *)"mekmitasdigoat", 14, NULL) &&
	      !sae_commit_with(&s, local_rand, local_mask));
	size_t n = sae_write_commit(&s, NULL, 0, c);
	CHECK(n == sizeof(local_commit) && !memcmp(c, local_commit, n));
	CHECK(!parse(&s, peer_commit, sizeof(peer_commit)) && !sae_process_commit(&s));
	CHECK(!memcmp(s.kck, kck, 32) && !memcmp(s.pmk, pmk, 32) && !memcmp(s.pmkid, pmkid, 16));
	CHECK(!sae_derive_pt((u8 *)"byteme", 6, (u8 *)"mekmitasdigoat", 14, "psk4internet", pt) &&
	      !sae_derive_pwe_from_pt(pt, addr1b, addr2b, pwe));
	CHECK(!memcmp(pwe + 1, pwe_19_x, 32) && !memcmp(pwe + 33, pwe_19_y, 32));
	/* the order times the generator, computed by BearSSL: (order - 1) G = -G */
	{
		size_t gl, ol;
		const u8 *G = br_ec_prime_i31.generator(BR_EC_secp256r1, &gl),
			 *O = br_ec_prime_i31.order(BR_EC_secp256r1, &ol);
		u8 q[65], k[32];
		memcpy(q, G, 65);
		memcpy(k, O, 32);
		k[31]--;
		CHECK(br_ec_prime_i31.mul(q, 65, k, 32, BR_EC_secp256r1) &&
		      !memcmp(q + 1, G + 1, 32) && (q[64] ^ G[64]) & 1);
	}
	t0 = osal_ns();
	for (int i = 0; i < 10; i++) {
		CHECK(run("correct horse", "correct horse", false, &s, &t));
	}
	u64 t1 = osal_ns();
	for (int i = 0; i < 10; i++) {
		CHECK(run("correct horse", "correct horse", true, &s, &t));
	}
	printf("SAE, one side: hunting and pecking %llu us, hash to element %llu us\n",
	       (t1 - t0) / 20000, (osal_ns() - t1) / 20000);
	for (int i = 0; i < 2; i++)
		CHECK(!run("correct horse", "correct horsf", i, &s, &t));
	CHECK(!run("a", "aa", true, &s, &t));
	for (int h = 0; h < 2; h++) {
		/* tokens, in both forms; our own commit back; another group; not a point; scalar 0,
		 * 1, too big */
		CHECK(run("pw", "pw", h, &s, &t));
		u8 tok[SAE_TOKEN_MAX];
		memset(tok, 7, sizeof(tok));
		for (u32 k = 32; k <= SAE_TOKEN_MAX; k += 17) {
			n = sae_write_commit(&t, tok, k, c);
			CHECK(n == SAE_COMMIT_LEN + k + (h ? 3 : 0));
			s.have_peer = false;
			CHECK(!parse(&s, c, n) && !memcmp(s.peer, t.own, 96));
		}
		CHECK(!sae_write_commit(&t, tok, SAE_TOKEN_MAX + 1, c));
		n = sae_write_commit(&s, NULL, 0, c);
		s.have_peer = false;
		CHECK(parse(&s, c, n) == SAE_SILENTLY_DISCARD);
		n = sae_write_commit(&t, NULL, 0, c);
		c[0] = 20;
		CHECK(parse(&s, c, n) == 77);
		c[0] = 19;
		c[60] ^= 1;
		CHECK(parse(&s, c, n) == SAE_FAIL);
		c[60] ^= 1;
		memcpy(g, c, n);
		memset(g + 2, 0, 32);
		CHECK(parse(&s, g, n) == SAE_FAIL);
		g[33] = 1;
		CHECK(parse(&s, g, n) == SAE_FAIL);
		memset(g + 2, 0xff, 32);
		CHECK(parse(&s, g, n) == SAE_FAIL);
		memcpy(g, c, n);
		memset(g + 34, 0xff, 32);
		CHECK(parse(&s, g, n) == SAE_FAIL);
		memset(g + 34, 0, 64);
		CHECK(parse(&s, g, n) == SAE_FAIL);
		CHECK(!s.have_peer);
		/* the peer's element = -scalar * PWE gives the point at infinity */
		{
			u8 q[65];
			memcpy(q, t.pwe, 65);
			CHECK(br_ec_prime_i31.mul(q, 65, t.own, 32, BR_EC_secp256r1));
			memcpy(g, c, 34);
			memcpy(g + 34, q + 1, 32);
			u32 b = 0;
			static const u8 p[32] = {0xff, 0xff, 0xff, 0xff, 0,    0,    0,    1,
						 0,    0,    0,    0,    0,    0,    0,    0,
						 0,    0,    0,    0,    0xff, 0xff, 0xff, 0xff,
						 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
			for (int i = 31; i >= 0; i--) {
				int v = p[i] - q[33 + i] - (int)b;
				b = v < 0;
				g[66 + i] = v;
			}
			struct sae x = s;
			CHECK(!parse(&x, g, n));
			CHECK(sae_process_commit(&x) && !zero32(x.pwe));
		}
		for (size_t i = 0; i < n; i++)
			CHECK(parse(&s, c, i) != 0);
		for (int i = 0; i < 1500; i++) {
			size_t m = rnd(3) ? n + rnd(9) : rnd(SAE_COMMIT_MAX);
			for (size_t k = 0; k < m; k++)
				g[k] = k < n && rnd(20) ? c[k] : rnd(256);
			struct sae x = s;
			u16 r = parse(&x, g, m);
			CHECK(r || !memcmp(x.peer + 32, t.own + 32, 64));
		}
		CHECK(!parse(&s, c, n) && !sae_process_commit(&s));
		u8 x[SAE_CONFIRM_LEN];
		sae_write_confirm(&t, x);
		for (size_t i = 0; i < sizeof(x); i++) {
			CHECK(confirm(&s, x, i));
			x[i] ^= 4;
			CHECK(confirm(&s, x, sizeof(x)));
			x[i] ^= 4;
		}
		CHECK(!confirm(&s, x, sizeof(x)));
	}
	CHECK(sae_prepare_commit(&s, addr1, addr2, (u8 *)"", 0, NULL) &&
	      sae_prepare_commit(&s, addr1, addr2, c, SAE_PW_MAX + 1, NULL));
}

/* exchanges with everything in them, for test/t_sae.py */
void t_sae_dump(void)
{
	static const char *const pw[] = {
		"a", "correct horse", "mekmitasdigoat",
		"0123456789012345678901234567890123456789012345678901234567890123",
		"caf\xc3\xa9 & more"};
	R = 5;
	for (int i = 0; i < 30; i++) {
		static struct sae s, t;
		u8 a[6], b[6], pt[65], ca[SAE_COMMIT_MAX], cb[SAE_COMMIT_MAX], xa[34], xb[34];
		const char *p = pw[i % 5], *n = i % 3 ? "Some network" : "x";
		for (int k = 0; k < 6; k++)
			a[k] = rnd(256), b[k] = rnd(256);
		bool h = i & 1;
		if (h)
			sae_derive_pt((u8 *)n, strlen(n), (u8 *)p, strlen(p), NULL, pt);
		sae_prepare_commit(&s, a, b, (u8 *)p, strlen(p), h ? pt : NULL);
		sae_prepare_commit(&t, b, a, (u8 *)p, strlen(p), h ? pt : NULL);
		sae_write_commit(&s, NULL, 0, ca);
		sae_write_commit(&t, NULL, 0, cb);
		if (sae_parse_commit(&s, cb, 98) || sae_parse_commit(&t, ca, 98) ||
		    sae_process_commit(&s) || sae_process_commit(&t)) {
			printf("SAE broken\n");
			return;
		}
		for (int k = 0; k <= i % 3; k++)
			sae_write_confirm(&s, xa);
		sae_write_confirm(&t, xb);
		printf("SAE h2e=%d", h);
#define HEX(name, d, n)                                       \
	do {                                                  \
		printf(" " name "=");                         \
		for (size_t z = 0; z < (n); z++)              \
			printf("%02x", ((const u8 *)(d))[z]); \
	} while (0)
		HEX("ssid", n, strlen(n));
		HEX("pw", p, strlen(p));
		HEX("a", a, 6);
		HEX("b", b, 6);
		HEX("ra", s.rand, 32);
		HEX("ca", ca, 98);
		HEX("cb", cb, 98);
		HEX("kck", s.kck, 32);
		HEX("pmk", s.pmk, 32);
		HEX("pmkid", s.pmkid, 16);
		HEX("xa", xa, 34);
		HEX("xb", xb, 34);
		printf("\n");
	}
}
