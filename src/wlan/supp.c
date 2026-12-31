// SPDX-License-Identifier: GPL-2.0-only
#include "supp.h"
#include "crypto.h"

/* EAPOL-Key frame, offsets from its start */
enum {
	O_VER = 0,
	O_TYPE = 1,
	O_LEN = 2,
	O_DESC = 4,
	O_INFO = 5,
	O_KEYLEN = 7,
	O_REPLAY = 9,
	O_NONCE = 17,
	O_IV = 49,
	O_RSC = 65,
	O_MIC = 81,
	O_KDLEN = 97,
	O_KD = 99
};

enum {
	I_PAIR = 0x8,
	I_INSTALL = 0x40,
	I_ACK = 0x80,
	I_MIC = 0x100,
	I_SECURE = 0x200,
	I_ERROR = 0x400,
	I_REQUEST = 0x800,
	I_ENC = 0x1000,
	I_SMK = 0x2000
};

enum { KCK = 0, KEK = 16, TK = 32 };

void (*supp_random_hook)(void *p, size_t n);

void supp_random(void *p, size_t n)
{
	if (supp_random_hook)
		supp_random_hook(p, n);
	else
		osal_random(p, n);
}

int supp_rsn_make(u8 *o, u8 akm, bool mfp, const u8 *pmkid)
{
	u8 *p = o;
	static const u8 a[] = {0x30, 0,    1,    0, 0, 0x0f, 0xac, 4,    1,   0,
			       0,    0x0f, 0xac, 4, 1, 0,    0,    0x0f, 0xac};
	memcpy(p, a, sizeof(a));
	p += sizeof(a);
	*p++ = akm;
	*p++ = mfp ? RSN_MFPC | (akm == AKM_SAE ? RSN_MFPR : 0) : 0;
	*p++ = 0;
	if (pmkid || mfp) {
		*p++ = !!pmkid;
		*p++ = 0;
		if (pmkid) {
			memcpy(p, pmkid, 16);
			p += 16;
		}
	}
	if (mfp) {
		memcpy(p, "\x00\x0f\xac\x06", 4);
		p += 4;
	}
	o[1] = p - o - 2;
	return p - o;
}

void supp_start(struct supp *s)
{
	crypto_wipe(&s->anonce, sizeof(*s) - offsetof(struct supp, anonce));
}

static void ptk_make(struct supp *s)
{
	u8 d[76];
	bool a = memcmp(s->aa, s->spa, 6) < 0, n = memcmp(s->anonce, s->snonce, 32) < 0;
	memcpy(d, a ? s->aa : s->spa, 6);
	memcpy(d + 6, a ? s->spa : s->aa, 6);
	memcpy(d + 12, n ? s->anonce : s->snonce, 32);
	memcpy(d + 44, n ? s->snonce : s->anonce, 32);
	if (s->akm == AKM_PSK)
		prf_sha1(s->pmk, 32, "Pairwise key expansion", d, 76, s->tptk, 48);
	else
		kdf_sha256(s->pmk, 32, "Pairwise key expansion", d, 76, s->tptk, 48);
	s->tptk_ok = true;
}

static u16 version(const struct supp *s)
{
	return s->akm == AKM_PSK ? 2 : s->akm == AKM_PSK_SHA256 ? 3 : 0;
}

static void mic(const struct supp *s, const u8 *ptk, const u8 *f, size_t n, u8 out[16])
{
	static const u8 zero[16];
	struct wbuf b[3] = {{f, O_MIC}, {zero, 16}, {f + O_MIC + 16, n - O_MIC - 16}};
	u8 d[20];
	if (s->akm == AKM_PSK) {
		hmac_sha1_v(ptk + KCK, 16, b, 3, d);
		memcpy(out, d, 16);
	} else
		aes_cmac(ptk + KCK, b, 3, out);
}

static void reply(const struct supp *s, struct supp_out *o, const u8 *in, u16 info, const u8 *ptk,
		  const u8 *nonce, const u8 *kd, size_t kn)
{
	u8 *f = o->reply;
	memset(f, 0, O_KD);
	f[O_VER] = 1; /* what stations say; access points with 2 take it */
	f[O_TYPE] = 3;
	put_unaligned_be16(O_KD - 4 + kn, f + O_LEN);
	f[O_DESC] = 2;
	put_unaligned_be16(info | I_MIC | version(s), f + O_INFO);
	memcpy(f + O_REPLAY, in + O_REPLAY, 8);
	if (nonce)
		memcpy(f + O_NONCE, nonce, 32);
	put_unaligned_be16(kn, f + O_KDLEN);
	if (kn)
		memcpy(f + O_KD, kd, kn);
	o->reply_len = O_KD + kn;
	mic(s, ptk, f, o->reply_len, f + O_MIC);
}

struct kdes {
	const u8 *rsn, *rsnx, *gtk, *igtk;
	u16 rsn_len, rsnx_len;
	u8 gtk_len, igtk_len;
}; /* rsn: whole elements; keys: with their two or eight bytes in front */

static bool kdes(const u8 *p, size_t n, struct kdes *k)
{
	memset(k, 0, sizeof(*k));
	while (n >= 2) {
		size_t l = p[1];
		if (p[0] == 0xdd && !l)
			return true; /* padding up to the end */
		if (l > n - 2)
			return false;
		if (p[0] == 0x30 && !k->rsn) {
			k->rsn = p;
			k->rsn_len = l + 2;
		}
		if (p[0] == 0xf4 && !k->rsnx) {
			k->rsnx = p;
			k->rsnx_len = l + 2;
		}
		if (p[0] == 0xdd && l >= 4 && !memcmp(p + 2, "\x00\x0f\xac", 3)) {
			if (p[5] == 1) {
				if (k->gtk)
					return false;
				k->gtk = p + 6;
				k->gtk_len = l - 4;
			}
			if (p[5] == 9) {
				if (k->igtk)
					return false;
				k->igtk = p + 6;
				k->igtk_len = l - 4;
			}
		}
		p += 2 + l;
		n -= 2 + l;
	}
	return true;
}

/* a group key goes to the card only when it is a new one: the same key again would set its counters
 * back (KRACK) */
static const char *group_keys(struct supp *s, const struct kdes *k, const u8 *f, struct supp_out *o)
{
	struct supp_key g = {0}, i = {0};
	if (k->gtk_len != 2 + (s->group_tkip ? 32 : 16))
		return "group key: wrong length";
	g.idx = k->gtk[0] & 3;
	g.len = k->gtk_len - 2;
	if (!g.idx)
		return "group key: index 0";
	memcpy(g.tk, k->gtk + 2, g.len);
	memcpy(g.rsc, f + O_RSC, 6);
	if (s->mfp) {
		if (!k->igtk || k->igtk_len != 2 + 6 + 16)
			return "management group key missing";
		i.idx = k->igtk[0];
		if (k->igtk[1] || (i.idx != 4 && i.idx != 5))
			return "management group key: wrong index";
		i.len = 16;
		memcpy(i.rsc, k->igtk + 2, 6);
		memcpy(i.tk, k->igtk + 8, 16);
		if (s->igtk.idx != i.idx || !crypto_same(s->igtk.tk, i.tk, 16)) {
			s->igtk = o->igtk = i;
			o->set_igtk = true;
		}
	}
	if (s->gtk.idx != g.idx || !crypto_same(s->gtk.tk, g.tk, 32)) {
		s->gtk = o->gtk = g;
		o->set_gtk = true;
	}
	crypto_wipe(&g, sizeof(g));
	crypto_wipe(&i, sizeof(i));
	return NULL;
}

const char *supp_rx(struct supp *s, const u8 *f, size_t n, struct supp_out *o)
{
	u16 info;
	size_t kn;
	u8 m[16], kd[1024];
	struct kdes k;
	const u8 *ptk = NULL;
	const char *e;
	memset(o, 0, sizeof(*o));
	if (n < 4 || f[O_TYPE] != 3)
		return "not a key frame";
	if (get_unaligned_be16(f + O_LEN) > n - 4)
		return "cut off";
	n = get_unaligned_be16(f + O_LEN) + 4;
	if (n < O_KD)
		return "too short";
	kn = get_unaligned_be16(f + O_KDLEN);
	if (kn > n - O_KD)
		return "key data cut off";
	info = get_unaligned_be16(f + O_INFO);
	if (f[O_DESC] != 2)
		return "another kind of key";
	if ((info & 7) != version(s))
		return "another key version";
	if (!(info & I_ACK) || (info & (I_REQUEST | I_ERROR | I_SMK)))
		return "not for a station";
	if (s->have_replay && memcmp(f + O_REPLAY, s->replay, 8) <= 0)
		return "an old frame again";
	if (!(info &
	      I_MIC)) { /* message 1: nobody has signed it, so it changes nothing that is in use */
		if (!(info & I_PAIR) || (info & (I_INSTALL | I_ENC)))
			return "not signed";
		if (!s->have_snonce) {
			supp_random(s->snonce, 32);
			s->have_snonce = true;
		}
		memcpy(s->anonce, f + O_NONCE, 32);
		ptk_make(s);
		{
			u8 x[72];
			memcpy(x, s->own_rsn, s->own_len);
			memcpy(x + s->own_len, s->own_rsnx, s->own_rsnx_len);
			reply(s, o, f, I_PAIR, s->tptk, s->snonce, x, s->own_len + s->own_rsnx_len);
		}
		return NULL;
	}
	if ((info & I_PAIR) && s->tptk_ok) {
		mic(s, s->tptk, f, n, m);
		if (crypto_same(m, f + O_MIC, 16))
			ptk = s->tptk;
	}
	if (!ptk && s->ptk_ok) {
		mic(s, s->ptk, f, n, m);
		if (crypto_same(m, f + O_MIC, 16))
			ptk = s->ptk;
	}
	if (!ptk)
		return "wrong signature";
	/* from here on it comes from somebody who knows the key */
	memcpy(s->replay, f + O_REPLAY, 8);
	s->have_replay = true;
	if (!(info & I_SECURE) || !(info & I_ENC))
		return "keys not encrypted";
	if (kn > sizeof(kd) || !aes_unwrap(ptk + KEK, f + O_KD, kn, kd))
		return "key data damaged";
	if (!kdes(kd, kn - 8, &k)) {
		e = "key data malformed";
		goto out;
	}
	if (info & I_PAIR) { /* message 3 */
		e = "message 3 with another nonce";
		if (!(info & I_INSTALL) || memcmp(f + O_NONCE, s->anonce, 32))
			goto out;
		/* what the access point says now, signed, must be what its beacons said: otherwise
		 * somebody has talked us into a weaker choice */
		if (!k.rsn || k.rsn_len != s->ap_rsn_len || memcmp(k.rsn, s->ap_rsn, k.rsn_len) ||
		    k.rsnx_len != s->ap_rsnx_len ||
		    (k.rsnx && memcmp(k.rsnx, s->ap_rsnx, k.rsnx_len))) {
			o->fail = 17;
			e = "the beacons told something else than message 3";
			goto out;
		}
		if (!k.gtk) {
			o->fail = 1;
			e = "message 3 without group key";
			goto out;
		}
		if ((e = group_keys(s, &k, f, o))) {
			o->fail = 1;
			o->set_gtk = o->set_igtk = false;
			goto out;
		}
		reply(s, o, f, I_PAIR | I_SECURE, ptk, NULL, NULL, 0);
		if (ptk == s->tptk) {
			bool same = s->ptk_ok && crypto_same(s->ptk + TK, s->tptk + TK, 16);
			memcpy(s->ptk, s->tptk, 48);
			s->ptk_ok = true;
			s->tptk_ok = false;
			s->have_snonce = false;
			crypto_wipe(s->tptk, 48);
			if (!same) {
				o->set_ptk = true;
				o->ptk.len = 16;
				memcpy(o->ptk.tk, s->ptk + TK, 16);
			}
		}
		o->done = true;
	} else { /* group message 1 */
		if (!k.gtk) {
			e = "group message without key";
			goto out;
		}
		if ((e = group_keys(s, &k, f, o))) {
			o->set_gtk = o->set_igtk = false;
			goto out;
		}
		reply(s, o, f, I_SECURE, ptk, NULL, NULL, 0);
	}
	e = NULL;
out:
	crypto_wipe(kd, sizeof(kd));
	return e;
}
