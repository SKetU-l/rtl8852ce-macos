/*
 * Simultaneous authentication of equals
 * Copyright (c) 2012-2016, Jouni Malinen <j@w1.fi>
 * Shared Dragonfly functionality
 * Copyright (c) 2019, The Linux Foundation
 *
 * This software may be distributed under the terms of the BSD license.
 * See LICENSE.hostap for more details.
 *
 * From hostap 2.11 (src/common/sae.c, src/common/dragonfly.c): the same steps in the same order,
 * for group 19 only, with buffers of a fixed size, and with BearSSL's constant-time integers and
 * points (src/bearssl) where hostap calls its crypto library. No password identifiers, no SAE-PK,
 * no FFC groups. Checked with the vectors of IEEE 802.11 annex J and hostap's tests (test/t_sae.c).
 */
#include "sae.h"
#include "crypto.h"
#include "supp.h"
#include "../bearssl/inner.h"
#define L SAE_LEN
typedef u32 bn[10]; /* BearSSL's form: length, then pieces of 31 bits */
static const u8 P[L] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
static const u8 P_2[L] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
			  0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
			  0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfd}; /* p - 2 */
static const u8 HALF[L] = {
	0x7f, 0xff, 0xff, 0xff, 0x80, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7f, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}; /* (p - 1) / 2 */
static const u8 ROOT[L] = {
	0x3f, 0xff, 0xff, 0xff, 0xc0, 0x00, 0x00, 0x00, 0x40, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}; /* (p + 1) / 4 */
static const u8 A[L] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
			0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc}; /* p - 3 */
static const u8 B[L] = {0x5a, 0xc6, 0x35, 0xd8, 0xaa, 0x3a, 0x93, 0xe7, 0xb3, 0xeb, 0xbd,
			0x55, 0x76, 0x98, 0x86, 0xbc, 0x65, 0x1d, 0x06, 0xb0, 0xcc, 0x53,
			0xb0, 0xf6, 0x3b, 0xce, 0x3c, 0x3e, 0x27, 0xd2, 0x60, 0x4b};
static const u8 Z[L] = {
	0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff,
	0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf5}; /* p - 10, sswu_curve_param */
static const u8 N[L] = {0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff,
			0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17,
			0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51}; /* the order */
static const u8 ONE[L] = {[L - 1] = 1};

/* ---- numbers modulo m (p or the order) ---- */
struct mod {
	bn m;
	u32 m0i;
};

static void mod_init(struct mod *m, const u8 *v)
{
	memset(m, 0, sizeof(*m));
	br_i31_decode(m->m, v, L);
	m->m0i = br_i31_ninv31(m->m[1]);
}

static u32 get(bn r, const u8 *v, const struct mod *m)
{
	return br_i31_decode_mod(r, v, L, m->m);
} /* 1 when it was smaller than m; else r is 0 */

static void put(u8 *o, const bn v)
{
	br_i31_encode(o, L, v);
}

static void add(bn r, const bn b, const struct mod *m)
{
	u32 c = br_i31_add(r, b, 1);
	br_i31_sub(r, m->m, c | NOT(br_i31_sub(r, m->m, 0)));
}

static void neg(bn r, const bn a, const struct mod *m)
{
	bn t;
	memcpy(t, m->m, sizeof(bn));
	br_i31_sub(t, a, 1);
	br_i31_sub(t, m->m, NOT(br_i31_sub(t, m->m, 0)));
	memcpy(r, t, sizeof(bn));
}

static void mul(bn r, const bn a, const bn b, const struct mod *m)
{
	bn t, u;
	memcpy(t, a, sizeof(bn));
	br_i31_to_monty(t, m->m);
	br_i31_montymul(u, t, b, m->m, m->m0i);
	memcpy(r, u, sizeof(bn));
}

static void power(bn r, const bn a, const u8 *e, const struct mod *m)
{
	bn x, t1, t2;
	memcpy(x, a, sizeof(bn));
	br_i31_modpow(x, e, L, m->m, m->m0i, t1, t2);
	memcpy(r, x, sizeof(bn));
	crypto_wipe(t1, sizeof(t1));
	crypto_wipe(t2, sizeof(t2));
}

static u32 is_one(const bn a)
{
	bn t;
	memcpy(t, a, sizeof(bn));
	t[1] ^= 1;
	return br_i31_iszero(t);
}

static void choose(u32 ctl, void *r, const void *yes, const void *no, size_t n)
{
	u8 *o = r;
	const u8 *y = yes, *x = no;
	u8 k = 0 - (u8)ctl;
	while (n--) {
		*o++ = (*y & k) | (*x & ~k);
		y++;
		x++;
	}
} /* const_time_select_bin; ctl 0 or 1 */

static void y_sqr(bn r, const bn x, const struct mod *p) /* x^3 + ax + b */
{
	bn t, u, k;
	mul(t, x, x, p);
	mul(t, t, x, p);
	get(k, A, p);
	mul(u, k, x, p);
	add(t, u, p);
	get(k, B, p);
	add(t, k, p);
	memcpy(r, t, sizeof(bn));
}

static int random_below(bn r, const struct mod *m, u8 *raw) /* 1 < r < m */
{
	u8 b[L];
	int i;
	for (i = 0; i < 100; i++) {
		supp_random(b, L);
		if (get(r, b, m) & NOT(br_i31_iszero(r)) & NOT(is_one(r)))
			break;
	}
	if (raw)
		memcpy(raw, b, L);
	crypto_wipe(b, L);
	return i < 100 ? 0 : -1;
}

/* ---- points: 04 x y ---- */
static int point_mul(u8 *q, const u8 *k)
{
	return br_ec_prime_i31.mul(q, 65, k, L, BR_EC_secp256r1) ? 0 : -1;
} /* 0 < k < order; false: q is not on the curve */

static int point_add(u8 *q, const u8 *b)
{
	return br_ec_prime_i31.muladd(q, b, 65, ONE, L, ONE, L, BR_EC_secp256r1) ? 0 : -1;
} /* false also for the point at infinity */

static int point_get(u8 *q, const u8 *xy)
{
	q[0] = 4;
	memcpy(q + 1, xy, 2 * L);
	u8 t[65];
	memcpy(t, q, 65);
	return point_mul(t, ONE);
} /* coordinates below p, on the curve */

static void hkdf_expand(const u8 *prk, const char *info, u8 *o, size_t n)
{
	u8 t[32], c = 1;
	struct wbuf b[3] = {{t, 0}, {info, strlen(info)}, {&c, 1}};
	for (; n; c++) {
		size_t k = min_t(size_t, n, 32);
		hmac_sha256_v(prk, 32, b, 3, t);
		b[0].n = 32;
		memcpy(o, t, k);
		o += k;
		n -= k;
	}
	crypto_wipe(t, 32);
}

/* ---- hunting and pecking ---- */
static u32 is_quadratic_residue_blind(const bn v, const bn qr, const bn qnr, const struct mod *p,
				      int *err)
{
	bn r, num, k;
	u32 odd;
	if (random_below(r, p, NULL)) {
		*err = -1;
		return 0;
	}
	/* num = v * r * r, times a residue when r is odd, else times a non-residue */
	mul(num, v, r, p);
	mul(num, num, r, p);
	odd = r[1] & 1;
	choose(odd, k, qr, qnr, sizeof(bn));
	mul(num, num, k, p);
	power(num, num, HALF, p);
	u32 one = is_one(num), zero = br_i31_iszero(num);
	crypto_wipe(r, sizeof(r));
	crypto_wipe(num, sizeof(num));
	crypto_wipe(k, sizeof(k));
	return NOT(zero) & NOT(odd ^ one); /* odd: 1 is a residue; even: -1 */
}

static int random_qr_qnr(bn qr, bn qnr, const struct mod *p)
{
	bool a = false, b = false;
	for (int i = 0; i < 200 && !(a && b); i++) {
		bn t, l;
		if (random_below(t, p, NULL))
			return -1;
		power(l, t, HALF, p);
		if (is_one(l)) {
			memcpy(qr, t, sizeof(bn));
			a = true;
		} else {
			memcpy(qnr, t, sizeof(bn));
			b = true;
		}
	}
	return a && b ? 0 : -1;
}

static void max_min_addr(const u8 *a, const u8 *b, u8 *o)
{
	bool x = memcmp(a, b, 6) > 0;
	memcpy(o, x ? a : b, 6);
	memcpy(o + 6, x ? b : a, 6);
}

int sae_derive_pwe(const u8 *addr1, const u8 *addr2, const u8 *pw, size_t pw_len, u8 pwe[65])
{
	struct mod p;
	bn qr, qnr, x, y;
	u8 addrs[12], stub[SAE_PW_MAX], tmp[SAE_PW_MAX], x_bin[L] = {0}, seed[32], cand[L], y1[L],
							 y2[L];
	u32 found = 0, odd = 0;
	int err = 0;
	if (!pw_len || pw_len > SAE_PW_MAX)
		return -1;
	mod_init(&p, P);
	if (random_qr_qnr(qr, qnr, &p))
		return -1;
	supp_random(stub, pw_len);
	max_min_addr(addr1, addr2, addrs);
	/* always 40 rounds, with a random password after the first good one, so that the time does
	 * not tell how many were needed */
	for (u8 counter = 1; (counter <= 40 || !found) && counter <= 200 && !err; counter++) {
		struct wbuf b[2] = {{tmp, pw_len}, {&counter, 1}};
		u32 in_range, ok;
		choose(found, tmp, stub, pw, pw_len);
		hmac_sha256_v(addrs, 12, b, 2, seed);
		kdf_sha256(seed, 32, "SAE Hunting and Pecking", P, L, cand, L);
		in_range = get(x, cand, &p);
		y_sqr(y, x, &p);
		ok = in_range & is_quadratic_residue_blind(y, qr, qnr, &p, &err);
		choose(found, x_bin, x_bin, cand, L);
		choose(found, &odd, &odd, &(u32){seed[31] & 1}, sizeof(odd));
		found |= ok;
	}
	if (!err && !found)
		err = -1;
	if (!err) {
		get(x, x_bin, &p);
		y_sqr(y, x, &p);
		power(y, y, ROOT, &p);
		put(y1, y);
		neg(y, y, &p);
		put(y2, y);
		pwe[0] = 4;
		memcpy(pwe + 1, x_bin, L);
		choose(NOT(odd ^ (y1[L - 1] & 1)), pwe + 1 + L, y1, y2, L);
	}
	crypto_wipe(stub, sizeof(stub));
	crypto_wipe(tmp, sizeof(tmp));
	crypto_wipe(x_bin, L);
	crypto_wipe(seed, 32);
	crypto_wipe(cand, L);
	crypto_wipe(y1, L);
	crypto_wipe(y2, L);
	crypto_wipe(x, sizeof(x));
	crypto_wipe(y, sizeof(y));
	return err;
}

/* ---- hash to element ---- */
static void sswu(const bn u, const struct mod *p, u8 out[65])
{
	bn z, u2, t1, t2, t, k, x1a, x1b, x1, gx1, x2, gx2, v, y;
	u32 m_is_zero, is_qr, is_eq;
	u8 a[L], b[L], uu[L];
	/* m = z^2 * u^4 + z * u^2; t = 1 / m, 0 for m = 0 */
	get(z, Z, p);
	mul(u2, u, u, p);
	mul(t1, z, u2, p);
	mul(t2, t1, t1, p);
	add(t1, t2, p);
	m_is_zero = br_i31_iszero(t1);
	power(t, t1, P_2, p);
	/* x1a = b / (z * a), x1b = (-b/a) * (1 + t) */
	get(k, A, p);
	mul(t1, z, k, p);
	power(t1, t1, P_2, p);
	get(t2, B, p);
	mul(x1a, t2, t1, p);
	neg(t1, t2, p);
	power(t2, k, P_2, p);
	mul(t1, t1, t2, p);
	get(t2, ONE, p);
	add(t2, t, p);
	mul(x1b, t1, t2, p);
	choose(m_is_zero, x1, x1a, x1b, sizeof(bn));
	y_sqr(gx1, x1, p);
	mul(t1, z, u2, p);
	mul(x2, t1, x1, p);
	y_sqr(gx2, x2, p);
	power(t1, gx1, HALF, p);
	is_qr = br_i31_iszero(t1) | is_one(t1);
	choose(is_qr, v, gx1, gx2, sizeof(bn));
	choose(is_qr, t2, x1, x2, sizeof(bn));
	out[0] = 4;
	put(out + 1, t2);
	power(y, v, ROOT, p);
	put(uu, u);
	put(a, y);
	neg(t1, y, p);
	put(b, t1);
	is_eq = NOT((uu[L - 1] ^ a[L - 1]) & 1);
	choose(is_eq, out + 1 + L, a, b, L);
	crypto_wipe(u2, sizeof(bn));
	crypto_wipe(t1, sizeof(bn));
	crypto_wipe(t2, sizeof(bn));
	crypto_wipe(t, sizeof(bn));
	crypto_wipe(x1a, sizeof(bn));
	crypto_wipe(x1b, sizeof(bn));
	crypto_wipe(x1, sizeof(bn));
	crypto_wipe(gx1, sizeof(bn));
	crypto_wipe(x2, sizeof(bn));
	crypto_wipe(gx2, sizeof(bn));
	crypto_wipe(v, sizeof(bn));
	crypto_wipe(y, sizeof(bn));
	crypto_wipe(a, L);
	crypto_wipe(b, L);
	crypto_wipe(uu, L);
}

int sae_derive_pt(const u8 *ssid, size_t ssid_len, const u8 *pw, size_t pw_len, const char *id,
		  u8 pt[65])
{
	struct mod p;
	bn u;
	u8 seed[32], val[L + L / 2], p2[65];
	struct wbuf b[2] = {{pw, pw_len}, {id, id ? strlen(id) : 0}};
	int r;
	if (!pw_len || pw_len > SAE_PW_MAX)
		return -1;
	mod_init(&p, P);
	hmac_sha256_v(ssid, ssid_len, b, 2,
		      seed); /* pwd-seed = HKDF-Extract(ssid, password [ || identifier ]) */
	hkdf_expand(seed, "SAE Hash to Element u1 P1", val, sizeof(val));
	br_i31_decode_reduce(u, val, sizeof(val), p.m);
	sswu(u, &p, pt);
	hkdf_expand(seed, "SAE Hash to Element u2 P2", val, sizeof(val));
	br_i31_decode_reduce(u, val, sizeof(val), p.m);
	sswu(u, &p, p2);
	r = point_add(pt, p2);
	crypto_wipe(seed, 32);
	crypto_wipe(val, sizeof(val));
	crypto_wipe(u, sizeof(u));
	crypto_wipe(p2, 65);
	return r;
}

int sae_derive_pwe_from_pt(const u8 pt[65], const u8 *addr1, const u8 *addr2, u8 pwe[65])
{
	static const u8 zero[32];
	bn m, v;
	u8 addrs[12], h[32], n1[L];
	struct wbuf b = {addrs, 12};
	int r;
	max_min_addr(addr1, addr2, addrs);
	hmac_sha256_v(zero, 32, &b, 1, h);
	/* val modulo (order - 1) + 1 */
	memcpy(n1, N, L);
	n1[L - 1]--;
	br_i31_decode(m, n1, L);
	br_i31_decode_reduce(v, h, 32, m);
	{
		bn one;
		br_i31_decode(one, ONE, L);
		one[0] = v[0];
		br_i31_add(v, one, 1);
	}
	put(h, v);
	memcpy(pwe, pt, 65);
	r = point_mul(pwe, h);
	crypto_wipe(h, 32);
	return r;
}

/* ---- the exchange ---- */
int sae_commit_with(struct sae *s, const u8 rand[L], const u8 mask[L])
{
	struct mod n, p;
	bn a, b, y;
	u8 e[65];
	mod_init(&n, N);
	mod_init(&p, P);
	if (!(get(a, rand, &n) & get(b, mask, &n)))
		return -1;
	add(a, b, &n);
	if (br_i31_iszero(a) | is_one(a))
		return -1;
	memcpy(s->rand, rand, L);
	put(s->own, a);
	/* COMMIT-ELEMENT = inverse(scalar-op(mask, PWE)) */
	memcpy(e, s->pwe, 65);
	if (point_mul(e, mask))
		return -1;
	memcpy(s->own + L, e + 1, L);
	get(y, e + 1 + L, &p);
	neg(y, y, &p);
	put(s->own + 2 * L, y);
	s->ready = true;
	return 0;
}

int sae_prepare_commit(struct sae *s, const u8 *own, const u8 *peer, const u8 *pw, size_t pw_len,
		       const u8 *pt)
{
	struct mod n;
	bn t;
	u8 r[L], m[L];
	int i, e = -1;
	crypto_wipe(s, sizeof(*s));
	s->h2e = pt;
	if (pt ? sae_derive_pwe_from_pt(pt, own, peer, s->pwe)
	       : sae_derive_pwe(own, peer, pw, pw_len, s->pwe))
		goto out;
	mod_init(&n, N);
	for (i = 0; i < 100 && e; i++)
		if (!random_below(t, &n, r) && !random_below(t, &n, m))
			e = sae_commit_with(s, r, m);
out:
	crypto_wipe(t, sizeof(t));
	crypto_wipe(r, L);
	crypto_wipe(m, L);
	if (e)
		crypto_wipe(s, sizeof(*s));
	return e;
}

size_t sae_write_commit(const struct sae *s, const u8 *token, size_t tn, u8 *o)
{
	u8 *p = o;
	if (tn > SAE_TOKEN_MAX)
		return 0;
	put_unaligned_le16(SAE_GROUP, p);
	p += 2;
	if (tn && !s->h2e) {
		memcpy(p, token, tn);
		p += tn;
	}
	memcpy(p, s->own, 3 * L);
	p += 3 * L;
	if (tn && s->h2e) {
		*p++ = 255;
		*p++ = 1 + tn;
		*p++ = 93;
		memcpy(p, token, tn);
		p += tn;
	} /* the Anti-Clogging Token Container element */
	return p - o;
}

u16 sae_parse_commit(struct sae *s, const u8 *d, size_t n)
{
	struct mod o;
	bn a;
	u8 q[65];
	const u8 *e;
	if (n < 2)
		return SAE_FAIL;
	if (get_unaligned_le16(d) != SAE_GROUP)
		return 77;
	d += 2;
	n -= 2; /* unsupported finite cyclic group */
	if (!s->h2e && n >= 3 * L + 32) {
		d += n - 3 * L;
		n = 3 * L;
	} /* a token before the scalar; hostap: shorter ones are something else behind the element
	   */
	if (n < 3 * L)
		return SAE_FAIL;
	mod_init(&o, N);
	if (!get(a, d, &o) || br_i31_iszero(a) || is_one(a))
		return SAE_FAIL; /* 1 < scalar < order */
	if (point_get(q, d + L))
		return SAE_FAIL;
	if (!memcmp(d, s->own, 3 * L))
		return SAE_SILENTLY_DISCARD; /* our own frame thrown back at us */
	if (s->have_peer && memcmp(s->peer, d, 3 * L))
		return SAE_SILENTLY_DISCARD; /* one exchange, one commit */
	e = d + 3 * L;
	n -= 3 * L;
	s->nrejected = 0;
	if (s->h2e)
		while (n >= 2 && e[1] <= n - 2) {
			if (e[0] == 255 && e[1] >= 3 && e[2] == 92) {
				u8 k = e[1] - 1;
				if (k & 1 || k > sizeof(s->rejected))
					return SAE_FAIL;
				memcpy(s->rejected, e + 3, k);
				s->nrejected = k;
			}
			n -= 2 + e[1];
			e += 2 + e[1];
		} /* the Rejected Groups element: part of the salt */
	memcpy(s->peer, d, 3 * L);
	s->have_peer = true;
	return 0;
}

int sae_process_commit(struct sae *s)
{
	static const u8 zero[32];
	struct mod n;
	bn a, b;
	u8 k[65], e[65], seed[32], val[L], keys[64];
	int r = -1;
	if (!s->ready || !s->have_peer)
		return -1;
	/* K = scalar-op(rand, elem-op(scalar-op(peer-commit-scalar, PWE), PEER-COMMIT-ELEMENT)); k
	 * = its x */
	memcpy(k, s->pwe, 65);
	e[0] = 4;
	memcpy(e + 1, s->peer + L, 2 * L);
	if (point_mul(k, s->peer) || point_add(k, e) || point_mul(k, s->rand))
		goto out;
	/* keyseed = H(salt, k); KCK || PMK = KDF(keyseed, "SAE KCK and PMK", (commit-scalar +
	 * peer-commit-scalar) mod order); PMKID = its first 128 bits */
	{
		struct wbuf w = {k + 1, L};
		if (s->nrejected)
			hmac_sha256_v(s->rejected, s->nrejected, &w, 1, seed);
		else
			hmac_sha256_v(zero, 32, &w, 1, seed);
	}
	mod_init(&n, N);
	get(a, s->own, &n);
	get(b, s->peer, &n);
	add(a, b, &n);
	put(val, a);
	kdf_sha256(seed, 32, "SAE KCK and PMK", val, L, keys, 64);
	memcpy(s->kck, keys, 32);
	memcpy(s->pmk, keys + 32, 32);
	memcpy(s->pmkid, val, 16);
	s->keys = true;
	r = 0;
out:
	crypto_wipe(k, 65);
	crypto_wipe(seed, 32);
	crypto_wipe(keys, 64);
	return r;
}

static void cn(const struct sae *s, const u8 *sc, const u8 *first, const u8 *second, u8 *o)
{
	struct wbuf b[3] = {{sc, 2}, {first, 3 * L}, {second, 3 * L}};
	hmac_sha256_v(s->kck, 32, b, 3, o);
}

size_t sae_write_confirm(struct sae *s, u8 o[SAE_CONFIRM_LEN])
{
	if (!s->keys)
		return 0;
	if (s->send_confirm < 0xffff)
		s->send_confirm++;
	put_unaligned_le16(s->send_confirm, o);
	cn(s, o, s->own, s->peer, o + 2);
	return SAE_CONFIRM_LEN;
}

int sae_check_confirm(struct sae *s, const u8 *d, size_t n)
{
	u8 v[32];
	if (!s->keys || n < SAE_CONFIRM_LEN)
		return -1;
	cn(s, d, s->peer, s->own, v);
	if (!crypto_same(v, d + 2, 32))
		return -1;
	s->rc = get_unaligned_le16(d);
	return 0;
}
