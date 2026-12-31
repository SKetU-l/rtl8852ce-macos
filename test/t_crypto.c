// SPDX-License-Identifier: GPL-2.0-only
/* Published vectors: FIPS 180 / 197, RFC 2202, 3394, 4231, 4493, IEEE 802.11 annex (PSK, PRF, PTK).
 */
#include "test.h"
#include "../src/wlan/crypto.h"

static int hd(char c)
{
	return c <= '9' ? c - '0' : (c | 32) - 'a' + 10;
}

static size_t hx(u8 *o, const char *h)
{
	size_t n = 0;
	for (; *h; h++) {
		if (*h == ' ')
			continue;
		int a = hd(h[0]), b = hd(h[1]);
		o[n++] = a << 4 | b;
		h++;
	}
	return n;
}

static int is(const u8 *p, const char *h)
{
	u8 b[256];
	size_t n = hx(b, h);
	if (!memcmp(p, b, n))
		return 1;
	printf("got %*phN\nnot %s\n", (int)min_t(size_t, n, 64), p, h);
	for (size_t i = 0; i < n; i++)
		printf("%02x", p[i]);
	printf("\n");
	return 0;
}

#define B(s) {s, sizeof(s) - 1}

void t_crypto(void)
{
	u8 o[96], k[64], d[128];
	size_t n;

	struct aes_key a;
	{
		struct wbuf b[] = {B("a"), B(""), B("bc")};
		sha1_v(b, 3, o);
		CHECK(is(o, "a9993e364706816aba3e25717850c26c9cd0d89d"));
		sha256_v(b, 3, o);
		CHECK(is(o, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"));
	}

	{
		struct wbuf b[] = {B("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")};
		sha1_v(b, 1, o);
		CHECK(is(o, "84983e441c3bd26ebaae4aa1f95129e5e54670f1"));
		sha256_v(b, 1, o);
		CHECK(is(o, "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"));
	}
	{
		struct wbuf b[] = {B("what do ya want "), B("for nothing?")};
		hmac_sha1_v((u8 *)"Jefe", 4, b, 2, o);
		CHECK(is(o, "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79"));
		hmac_sha256_v((u8 *)"Jefe", 4, b, 2, o);
		CHECK(is(o, "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"));
	}
	{
		u8 big[131];
		memset(big, 0xaa, 131);
		struct wbuf b = B("Test Using Larger Than Block-Size Key - Hash Key First");
		hmac_sha1_v(big, 80, &b, 1, o);
		CHECK(is(o, "aa4ae5e15272d00e95705637ce8a3b55ed402112"));
		hmac_sha256_v(big, 131, &b, 1, o);
		CHECK(is(o, "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"));
	}
	memset(k, 0x0b, 20);
	prf_sha1(k, 20, "prefix", (u8 *)"Hi There", 8, o, 64);
	CHECK(is(o, "bcd4c650b30b9684951829e0d75f9d54b862175ed9f00606e17d8da35402ffee75df78c3d31e0f"
		    "889f012120c0862beb67753e7439ae242edb8373698356cf5a"));
	wpa_psk("password", 8, (u8 *)"IEEE", 4, o);
	CHECK(is(o, "f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e"));
	wpa_psk("ThisIsAPassword", 15, (u8 *)"ThisIsASSID", 11, o);
	CHECK(is(o, "0dc0d6eb90555ed6419756b9a15ec3e3209b63df707dd508d14581f8982721af"));
	wpa_psk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 32, (u8 *)"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ",
		32, o);
	CHECK(is(o, "becb93866bb8c3832cb777c2f559807c8c59afcb6eae734885001300a981cc62"));
	hx(k, "000102030405060708090a0b0c0d0e0f");
	hx(d, "00112233445566778899aabbccddeeff");
	aes_init(&a, k);
	aes_enc(&a, d, o);
	CHECK(is(o, "69c4e0d86a7b0430d8cdb78070b4c55a"));
	aes_dec(&a, o, o);
	CHECK(is(o, "00112233445566778899aabbccddeeff"));
	aes_wrap(k, d, 16, o);
	CHECK(is(o, "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5"));
	CHECK(aes_unwrap(k, o, 24, o + 32) && !memcmp(o + 32, d, 16));
	o[9] ^= 1;
	CHECK(!aes_unwrap(k, o, 24, o + 32) && !o[32]);
	CHECK(!aes_unwrap(k, o, 16, o + 32) && !aes_unwrap(k, o, 25, o + 32) &&
	      !aes_unwrap(k, o, 0, o + 32));
	hx(k, "2b7e151628aed2a6abf7158809cf4f3c");
	n = hx(d, "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411"
		  "e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
	CHECK(n == 64);
	{
		struct wbuf b[] = {{d, 0}, {d, 0}};
		aes_cmac(k, b, 1, o);
		CHECK(is(o, "bb1d6929e95937287fa37d129b756746"));
		b[0].n = 16;
		aes_cmac(k, b, 1, o);
		CHECK(is(o, "070a16b46b4d4144f79bdd9dd04a287c"));
		b[0].n = 7;
		b[1].p = d + 7;
		b[1].n = 33;
		aes_cmac(k, b, 2, o);
		CHECK(is(o, "dfa66747de9ae63030ca32611497c827"));
		b[1].n = 57;
		aes_cmac(k, b, 2, o);
		CHECK(is(o, "51f0bebf7e3b9d92fc49741779363cfe"));
	}
	CHECK(crypto_same("ab", "ab", 2) && !crypto_same("ab", "ac", 2));
}
