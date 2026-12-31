// SPDX-License-Identifier: GPL-2.0-only
#include "crypto.h"

bool crypto_same(const void *a, const void *b, size_t n)
{
	const volatile u8 *x = a, *y = b;
	u8 d = 0;
	while (n--)
		d |= *x++ ^ *y++;
	return !d;
}

void crypto_wipe(void *p, size_t n)
{
	volatile u8 *x = p;
	while (n--)
		*x++ = 0;
}

static u32 rl(u32 x, int n)
{
	return x << n | x >> (32 - n);
}

static u32 rr(u32 x, int n)
{
	return x >> n | x << (32 - n);
}

struct sha {
	u32 h[8];
	u64 n;
	u8 b[64];
	void (*block)(u32 *, const u8 *);
	int words;
};

static void sha1_block(u32 *h, const u8 *p)
{
	u32 w[80], a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], t;
	int i;
	for (i = 0; i < 16; i++)
		w[i] = get_unaligned_be32(p + 4 * i);
	for (; i < 80; i++)
		w[i] = rl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
	for (i = 0; i < 80; i++) {
		t = rl(a, 5) + e + w[i] +
		    (i < 20   ? ((b & c) | (~b & d)) + 0x5a827999
		     : i < 40 ? (b ^ c ^ d) + 0x6ed9eba1
		     : i < 60 ? ((b & c) | (b & d) | (c & d)) + 0x8f1bbcdc
			      : (b ^ c ^ d) + 0xca62c1d6);
		e = d;
		d = c;
		c = rl(b, 30);
		b = a;
		a = t;
	}
	h[0] += a;
	h[1] += b;
	h[2] += c;
	h[3] += d;
	h[4] += e;
}

static const u32 K[64] = {0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
			  0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
			  0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
			  0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
			  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
			  0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
			  0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
			  0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
			  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
			  0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
			  0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};

static void sha256_block(u32 *h, const u8 *p)
{
	u32 w[64], s[8], t, u;
	int i;
	for (i = 0; i < 16; i++)
		w[i] = get_unaligned_be32(p + 4 * i);
	for (; i < 64; i++)
		w[i] = w[i - 16] + w[i - 7] +
		       (rr(w[i - 15], 7) ^ rr(w[i - 15], 18) ^ w[i - 15] >> 3) +
		       (rr(w[i - 2], 17) ^ rr(w[i - 2], 19) ^ w[i - 2] >> 10);
	memcpy(s, h, 32);
	for (i = 0; i < 64; i++) {
		t = s[7] + (rr(s[4], 6) ^ rr(s[4], 11) ^ rr(s[4], 25)) +
		    ((s[4] & s[5]) ^ (~s[4] & s[6])) + K[i] + w[i];
		u = (rr(s[0], 2) ^ rr(s[0], 13) ^ rr(s[0], 22)) +
		    ((s[0] & s[1]) ^ (s[0] & s[2]) ^ (s[1] & s[2]));
		s[7] = s[6];
		s[6] = s[5];
		s[5] = s[4];
		s[4] = s[3] + t;
		s[3] = s[2];
		s[2] = s[1];
		s[1] = s[0];
		s[0] = t + u;
	}
	for (i = 0; i < 8; i++)
		h[i] += s[i];
}

static void sha_init(struct sha *s, int is256)
{
	static const u32 h1[8] = {0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0},
			 h2[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
				  0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
	memcpy(s->h, is256 ? h2 : h1, 32);
	s->n = 0;
	s->block = is256 ? sha256_block : sha1_block;
	s->words = is256 ? 8 : 5;
}

static void sha_add(struct sha *s, const void *data, size_t n)
{
	const u8 *p = data;
	while (n) {
		size_t o = s->n % 64, k = min_t(size_t, n, 64 - o);
		memcpy(s->b + o, p, k);
		s->n += k;
		p += k;
		n -= k;
		if (o + k == 64)
			s->block(s->h, s->b);
	}
}

static void sha_end(struct sha *s, u8 *out)
{
	u8 len[8];
	u64 bits = s->n * 8;
	put_unaligned_be64(bits, len);
	sha_add(s, "\x80", 1);
	while (s->n % 64 != 56)
		sha_add(s, "", 1);
	sha_add(s, len, 8);
	for (int i = 0; i < s->words; i++)
		put_unaligned_be32(s->h[i], out + 4 * i);
}

static void hash_v(int is256, const struct wbuf *b, int n, u8 *out)
{
	struct sha s;
	sha_init(&s, is256);
	while (n--) {
		sha_add(&s, b->p, b->n);
		b++;
	}
	sha_end(&s, out);
	crypto_wipe(&s, sizeof(s));
}

void sha1_v(const struct wbuf *b, int n, u8 out[20])
{
	hash_v(0, b, n, out);
}

void sha256_v(const struct wbuf *b, int n, u8 out[32])
{
	hash_v(1, b, n, out);
}

struct hmac {
	struct sha in, out;
}; /* both after the key block, so that many messages with one key cost less */

static void hmac_init(struct hmac *h, int is256, const u8 *key, size_t klen)
{
	u8 k[64] = {0}, x[64];
	int i;
	if (klen > 64) {
		struct wbuf b = {key, klen};
		hash_v(is256, &b, 1, k);
	} else
		memcpy(k, key, klen);
	for (i = 0; i < 64; i++)
		x[i] = k[i] ^ 0x36;
	sha_init(&h->in, is256);
	sha_add(&h->in, x, 64);
	for (i = 0; i < 64; i++)
		x[i] = k[i] ^ 0x5c;
	sha_init(&h->out, is256);
	sha_add(&h->out, x, 64);
	crypto_wipe(k, 64);
	crypto_wipe(x, 64);
}

static void hmac_run(const struct hmac *h, const struct wbuf *b, int n, u8 *out)
{
	struct sha s = h->in;
	u8 d[32];
	while (n--) {
		sha_add(&s, b->p, b->n);
		b++;
	}
	sha_end(&s, d);
	s = h->out;
	sha_add(&s, d, s.words * 4);
	sha_end(&s, out);
	crypto_wipe(&s, sizeof(s));
	crypto_wipe(d, sizeof(d));
}

void hmac_sha1_v(const u8 *key, size_t klen, const struct wbuf *b, int n, u8 out[20])
{
	struct hmac h;
	hmac_init(&h, 0, key, klen);
	hmac_run(&h, b, n, out);
	crypto_wipe(&h, sizeof(h));
}

void hmac_sha256_v(const u8 *key, size_t klen, const struct wbuf *b, int n, u8 out[32])
{
	struct hmac h;
	hmac_init(&h, 1, key, klen);
	hmac_run(&h, b, n, out);
	crypto_wipe(&h, sizeof(h));
}

void prf_sha1(const u8 *key, size_t klen, const char *label, const u8 *data, size_t dlen, u8 *out,
	      size_t olen)
{
	u8 c = 0, d[20];
	struct wbuf b[3] = {{label, strlen(label) + 1}, {data, dlen}, {&c, 1}};
	for (; olen; c++) {
		size_t k = min_t(size_t, olen, 20);
		hmac_sha1_v(key, klen, b, 3, d);
		memcpy(out, d, k);
		out += k;
		olen -= k;
	}
	crypto_wipe(d, 20);
}

void kdf_sha256(const u8 *key, size_t klen, const char *label, const u8 *data, size_t dlen, u8 *out,
		size_t olen)
{
	u8 d[32], c[2], l[2];
	u16 i = 1;
	struct wbuf b[4] = {{c, 2}, {label, strlen(label)}, {data, dlen}, {l, 2}};
	put_unaligned_le16(olen * 8, l);
	for (; olen; i++) {
		size_t k = min_t(size_t, olen, 32);
		put_unaligned_le16(i, c);
		hmac_sha256_v(key, klen, b, 4, d);
		memcpy(out, d, k);
		out += k;
		olen -= k;
	}
	crypto_wipe(d, 32);
}

void wpa_psk(const char *pass, size_t plen, const u8 *ssid, size_t slen, u8 pmk[32])
{
	struct hmac h;
	u8 t[20], x[20], c[4];
	hmac_init(&h, 0, (const u8 *)pass, plen);
	for (int i = 1; i <= 2; i++) {
		struct wbuf b[2] = {{ssid, slen}, {c, 4}}, u = {t, 20};
		put_unaligned_be32(i, c);
		hmac_run(&h, b, 2, t);
		memcpy(x, t, 20);
		for (int r = 1; r < 4096; r++) {
			hmac_run(&h, &u, 1, t);
			for (int k = 0; k < 20; k++)
				x[k] ^= t[k];
		}
		memcpy(pmk + 20 * (i - 1), x, i == 1 ? 20 : 12);
	}
	crypto_wipe(&h, sizeof(h));
	crypto_wipe(t, 20);
	crypto_wipe(x, 20);
}

/* AES-128; the tables are worked out at the first use */
static u8 S[256], IS[256];
static volatile int ready;

static u8 x2(u8 a)
{
	return a << 1 ^ (a >> 7) * 0x1b;
}

static u8 mul(u8 a, u8 b)
{
	u8 r = 0;
	for (; b; b >>= 1, a = x2(a))
		if (b & 1)
			r ^= a;
	return r;
}

static void tables(void)
{
	u8 p = 1, q = 1;
	do {
		p ^= x2(p);
		q ^= q << 1;
		q ^= q << 2;
		q ^= q << 4;
		if (q & 0x80)
			q ^= 9;
		u8 s = q ^ (u8)(q << 1 | q >> 7) ^ (u8)(q << 2 | q >> 6) ^ (u8)(q << 3 | q >> 5) ^
		       (u8)(q << 4 | q >> 4) ^ 0x63;
		S[p] = s;
		IS[s] = p;
	} while (p != 1);
	S[0] = 0x63;
	IS[0x63] = 0;
	__sync_synchronize();
	ready = 1;
}

void aes_init(struct aes_key *k, const u8 key[16])
{
	u8 *r = k->rk[0], rc = 1;
	if (!ready)
		tables();
	memcpy(r, key, 16);
	for (int i = 16; i < 176; i += 4) {
		u8 t[4];
		memcpy(t, r + i - 4, 4);
		if (i % 16 == 0) {
			u8 a = t[0];
			t[0] = S[t[1]] ^ rc;
			t[1] = S[t[2]];
			t[2] = S[t[3]];
			t[3] = S[a];
			rc = x2(rc);
		}
		for (int j = 0; j < 4; j++)
			r[i + j] = r[i + j - 16] ^ t[j];
	}
}

static void ark(u8 *s, const u8 *k)
{
	for (int i = 0; i < 16; i++)
		s[i] ^= k[i];
}

void aes_enc(const struct aes_key *k, const u8 in[16], u8 out[16])
{
	u8 s[16], t[16];
	memcpy(s, in, 16);
	ark(s, k->rk[0]);
	for (int r = 1; r <= 10; r++) {
		for (int i = 0; i < 16; i++)
			t[i] = S[s[(i + i % 4 * 4) % 16]];
		if (r < 10)
			for (int c = 0; c < 16; c += 4) {
				u8 a = t[c], b = t[c + 1], d = t[c + 2], e = t[c + 3],
				   x = a ^ b ^ d ^ e;
				s[c] = a ^ x ^ x2(a ^ b);
				s[c + 1] = b ^ x ^ x2(b ^ d);
				s[c + 2] = d ^ x ^ x2(d ^ e);
				s[c + 3] = e ^ x ^ x2(e ^ a);
			}
		else
			memcpy(s, t, 16);
		ark(s, k->rk[r]);
	}
	memcpy(out, s, 16);
}

void aes_dec(const struct aes_key *k, const u8 in[16], u8 out[16])
{
	u8 s[16], t[16];
	memcpy(s, in, 16);
	ark(s, k->rk[10]);
	for (int r = 9; r >= 0; r--) {
		for (int i = 0; i < 16; i++)
			t[(i + i % 4 * 4) % 16] = IS[s[i]];
		ark(t, k->rk[r]);
		if (r)
			for (int c = 0; c < 16; c += 4)
				for (int j = 0; j < 4; j++)
					s[c + j] = mul(t[c + j], 14) ^ mul(t[c + (j + 1) % 4], 11) ^
						   mul(t[c + (j + 2) % 4], 13) ^
						   mul(t[c + (j + 3) % 4], 9);
		else
			memcpy(s, t, 16);
	}
	memcpy(out, s, 16);
}

static void dbl(u8 *b)
{
	u8 c = b[0] >> 7;
	for (int i = 0; i < 15; i++)
		b[i] = b[i] << 1 | b[i + 1] >> 7;
	b[15] = b[15] << 1 ^ c * 0x87;
}

void aes_cmac(const u8 key[16], const struct wbuf *b, int n, u8 out[16])
{
	struct aes_key k;
	u8 x[16] = {0}, l[16] = {0};
	size_t o = 0;
	aes_init(&k, key);
	aes_enc(&k, l, l);
	dbl(l);
	while (n--) {
		const u8 *p = b->p;
		for (size_t i = 0; i < b->n; i++) {
			if (o == 16) {
				aes_enc(&k, x, x);
				o = 0;
			}
			x[o++] ^= p[i];
		}
		b++;
	}
	if (o < 16) {
		x[o] ^= 0x80;
		dbl(l);
	}
	ark(x, l);
	aes_enc(&k, x, out);
	crypto_wipe(&k, sizeof(k));
}

void aes_wrap(const u8 kek[16], const u8 *plain, size_t n, u8 *out)
{
	struct aes_key k;
	u8 b[16];
	u64 t = 0;
	size_t m = n / 8;
	aes_init(&k, kek);
	memmove(out + 8, plain, n);
	memset(b, 0xa6, 8);
	for (int j = 0; j < 6; j++)
		for (size_t i = 1; i <= m; i++) {
			memcpy(b + 8, out + 8 * i, 8);
			aes_enc(&k, b, b);
			put_unaligned_be64(get_unaligned_be64(b) ^ ++t, b);
			memcpy(out + 8 * i, b + 8, 8);
		}
	memcpy(out, b, 8);
	crypto_wipe(&k, sizeof(k));
}

bool aes_unwrap(const u8 kek[16], const u8 *w, size_t n, u8 *plain)
{
	struct aes_key k;
	u8 b[16], bad = 0;
	size_t m;
	u64 t;
	if (n < 24 || n % 8)
		return false;
	m = n / 8 - 1;
	t = 6 * m;
	aes_init(&k, kek);
	memcpy(b, w, 8);
	memmove(plain, w + 8, n - 8);
	for (int j = 0; j < 6; j++)
		for (size_t i = m; i; i--) {
			put_unaligned_be64(get_unaligned_be64(b) ^ t--, b);
			memcpy(b + 8, plain + 8 * (i - 1), 8);
			aes_dec(&k, b, b);
			memcpy(plain + 8 * (i - 1), b + 8, 8);
		}
	for (int i = 0; i < 8; i++)
		bad |= b[i] ^ 0xa6;
	crypto_wipe(&k, sizeof(k));
	if (bad)
		crypto_wipe(plain, n - 8);
	return !bad;
}
