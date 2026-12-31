/* SPDX-License-Identifier: GPL-2.0-only */
/* The few cryptographic functions that joining a network needs. Data frames are encrypted by the
 * card. Tested with published vectors (test/t_crypto.c). */
#ifndef WLAN_CRYPTO_H
#define WLAN_CRYPTO_H
#include <shim.h>

struct wbuf {
	const void *p;
	size_t n;
}; /* hash functions take the message in pieces */

void sha1_v(const struct wbuf *b, int n, u8 out[20]);
void sha256_v(const struct wbuf *b, int n, u8 out[32]);
void hmac_sha1_v(const u8 *key, size_t klen, const struct wbuf *b, int n, u8 out[20]);
void hmac_sha256_v(const u8 *key, size_t klen, const struct wbuf *b, int n, u8 out[32]);
void prf_sha1(const u8 *key, size_t klen, const char *label, const u8 *data, size_t dlen, u8 *out,
	      size_t olen); /* 802.11 PRF-n */
void kdf_sha256(const u8 *key, size_t klen, const char *label, const u8 *data, size_t dlen, u8 *out,
		size_t olen); /* 802.11 KDF-Hash-n */
void wpa_psk(const char *pass, size_t plen, const u8 *ssid, size_t slen,
	     u8 pmk[32]); /* PBKDF2, 4096 rounds: some 10 ms */

struct aes_key {
	u8 rk[11][16];
};

void aes_init(struct aes_key *k, const u8 key[16]);
void aes_enc(const struct aes_key *k, const u8 in[16], u8 out[16]);
void aes_dec(const struct aes_key *k, const u8 in[16], u8 out[16]);
void aes_cmac(const u8 key[16], const struct wbuf *b, int n, u8 out[16]);
void aes_wrap(const u8 kek[16], const u8 *plain, size_t n,
	      u8 *out); /* n a multiple of 8; out: n + 8 */
bool aes_unwrap(const u8 kek[16], const u8 *wrapped, size_t n,
		u8 *plain); /* n with the 8 of the check value; plain: n - 8; false: wrong */
bool crypto_same(const void *a, const void *b,
		 size_t n); /* takes the same time wherever they differ */
void crypto_wipe(void *p, size_t n);
#endif
