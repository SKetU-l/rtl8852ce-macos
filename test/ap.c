// SPDX-License-Identifier: GPL-2.0-only
#include "test.h"
#include "../src/wlan/crypto.h"
#include "ap.h"

void ap_init(struct ap *a, u8 akm, bool mfp)
{
	static const u8 aa[] = {2, 0xaa, 1, 2, 3, 4}, sp[] = {2, 0x11, 0x22, 0x33, 0x44, 0x55};
	memset(a, 0, sizeof(*a));
	memcpy(a->aa, aa, 6);
	memcpy(a->spa, sp, 6);
	a->akm = akm;
	a->mfp = mfp;
	for (int i = 0; i < 32; i++)
		a->pmk[i] = i * 7 + 1;
	for (int i = 0; i < 16; i++)
		a->gtk[i] = i + 0x40, a->igtk[i] = 0x90 - i;
	a->gtk_idx = 1;
	a->rsc[0] = 9;
	a->rsn_len = supp_rsn_make(a->rsn, akm, mfp, NULL);
}

static u16 ver(struct ap *a)
{
	return a->akm == AKM_PSK ? 2 : a->akm == AKM_PSK_SHA256 ? 3 : 0;
}

static void sign(struct ap *a, u8 *f, size_t n, u8 *out)
{
	struct wbuf b = {f, n};
	u8 d[20];
	if (a->akm == AKM_PSK) {
		hmac_sha1_v(a->ptk, 16, &b, 1, d);
		memcpy(out, d, 16);
	} else
		aes_cmac(a->ptk, &b, 1, out);
}

static size_t frame(struct ap *a, u8 *f, u16 info, const u8 *nonce, const u8 *kd, size_t kn)
{
	u8 m[16];
	memset(f, 0, 99);
	f[0] = 2;
	f[1] = 3;
	f[4] = 2;
	put_unaligned_be16(info | ver(a), f + 5);
	f[8] = 16;
	put_unaligned_be64(++a->replay, f + 9);
	if (nonce)
		memcpy(f + 17, nonce, 32);
	memcpy(f + 65, a->rsc, 6);
	if (kn) {
		u8 p[512];
		memcpy(p, kd, kn);
		if (kn % 8 || kn < 16) {
			p[kn++] = 0xdd;
			while (kn % 8 || kn < 16)
				p[kn++] = 0;
		}
		aes_wrap(a->ptk + 16, p, kn, f + 99);
		kn += 8;
	}
	put_unaligned_be16(95 + kn, f + 2);
	put_unaligned_be16(kn, f + 97);
	if (info & 0x100) {
		sign(a, f, 99 + kn, m);
		memcpy(f + 81, m, 16);
	}
	return 99 + kn;
}

size_t ap_msg1(struct ap *a, u8 *f)
{
	osal_random(a->anonce, 32);
	return frame(a, f, 0x88, a->anonce, NULL, 0);
}

static size_t kde(u8 *p, u8 type, const void *d, size_t n)
{
	p[0] = 0xdd;
	p[1] = 4 + n;
	memcpy(p + 2, "\x00\x0f\xac", 3);
	p[5] = type;
	memcpy(p + 6, d, n);
	return n + 6;
}

static size_t groupdata(struct ap *a, u8 *p)
{
	u8 g[40] = {a->gtk_idx | (a->bad == 1 ? 0 : 0), 0}, *q = p;
	if (a->bad == 1)
		g[0] = 0;
	memcpy(g + 2, a->gtk, 16);
	if (a->bad != 2)
		q += kde(q, 1, g, a->bad == 3 ? 10 : 18);
	if (a->bad == 4)
		q += kde(q, 1, g, 18);
	if (a->mfp && a->bad != 7) {
		u8 i[24] = {4 + a->igtk_idx};
		memcpy(i + 2, a->ipn, 6);
		memcpy(i + 8, a->igtk, 16);
		q += kde(q, 9, i, 24);
	}
	if (a->bad == 5) {
		*q++ = 0xdd;
		*q++ = 200;
	}
	return q - p;
}

size_t ap_msg3(struct ap *a, u8 *f)
{
	u8 p[300];
	size_t n = 0, r;
	if (a->bad != 6) {
		memcpy(p, a->rsn, a->rsn_len);
		n = a->rsn_len;
		memcpy(p + n, a->rsnx, a->rsnx_len);
		n += a->rsnx_len;
	}
	n += groupdata(a, p + n);
	r = frame(a, f, 0x13c8, a->anonce, p, n);
	return r;
}

size_t ap_group(struct ap *a, u8 *f)
{
	u8 p[300];
	return frame(a, f, 0x1380, NULL, p, groupdata(a, p));
}

void ap_force(struct ap *a, const u8 *f)
{
	u8 d[76];
	bool x = memcmp(a->aa, a->spa, 6) < 0, y = memcmp(a->anonce, f + 17, 32) < 0;
	memcpy(d, x ? a->aa : a->spa, 6);
	memcpy(d + 6, x ? a->spa : a->aa, 6);
	memcpy(d + 12, y ? a->anonce : f + 17, 32);
	memcpy(d + 44, y ? f + 17 : a->anonce, 32);
	(a->akm == AKM_PSK ? prf_sha1 : kdf_sha256)(a->pmk, 32, "Pairwise key expansion", d, 76,
						    a->ptk, 48);
}

int ap_rx(struct ap *a, const u8 *in, size_t n)
{
	u8 f[600], m[16];
	u16 info;
	if (n < 99 || n > 600 || in[1] != 3 || get_unaligned_be16(in + 2) != n - 4 ||
	    get_unaligned_be16(in + 97) != n - 99)
		return -1;
	memcpy(f, in, n);
	info = get_unaligned_be16(f + 5);
	if (get_unaligned_be64(f + 9) != a->replay || (info & 7) != ver(a) || !(info & 0x100) ||
	    info & 0x80)
		return -1;
	if ((info & 8) && !(info & 0x200))
		ap_force(a, f);
	memset(f + 81, 0, 16);
	sign(a, f, n, m);
	if (memcmp(m, in + 81, 16))
		return -1;
	return !(info & 8) ? 6 : info & 0x200 ? 4 : 2;
}
