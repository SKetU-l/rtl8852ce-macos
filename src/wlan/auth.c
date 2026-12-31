// SPDX-License-Identifier: GPL-2.0-only
/* Authentication: open, or SAE (WPA3-Personal) in the order of wpa_supplicant's sme.c; which kind
 * of key a network gets; and the keys kept for coming back without a new SAE (PMKSA caching). With
 * the wiphy lock. */
#include "wlan.h"
#include "crypto.h"
#define PMKSA_NS (43200ull * 1000000000) /* dot11RSNAConfigPMKLifetime, as wpa_supplicant */
/* The key management for this network with what the user gave, 0: none. SAE before everything else
 * (as wpa_supplicant with all of them allowed); never less than was asked for (sae_only), and on 6
 * GHz nothing but SAE */
int wlan_no_mfp;

int wlan_akm(const struct rsn_info *r, const struct wlan_join *j, int band, bool *mfp)
{
	bool psk = j->has_pmk || (j->pw_len >= 8 && j->pw_len <= 63);
	*mfp = r->caps & RSN_MFPC && r->group_mgmt == CIPHER_BIP_CMAC && !wlan_no_mfp;
	if (!(r->pairwise & RSNBIT(CIPHER_CCMP)) || r->group != CIPHER_CCMP ||
	    (r->caps & RSN_MFPR && !*mfp))
		return 0;
	if (r->akm & RSNBIT(AKM_SAE) && j->pw_len && *mfp && !j->no_sae)
		return AKM_SAE;
	if (j->sae_only || band == NL80211_BAND_6GHZ || !psk)
		return 0;
	if (r->akm & RSNBIT(AKM_PSK_SHA256) && (*mfp || !(r->akm & RSNBIT(AKM_PSK))))
		return AKM_PSK_SHA256;
	return r->akm & RSNBIT(AKM_PSK) ? AKM_PSK : 0;
}

/* ---- keys from earlier SAE exchanges, by access point; only as long as the connection is wanted
 * ---- */
static void tag(const struct wlan_join *j, u8 t[32])
{
	u8 n = j->ssid_len;
	struct wbuf b[3] = {{&n, 1}, {j->ssid, j->ssid_len}, {j->pw, j->pw_len}};
	sha256_v(b, 3, t);
}

static struct wpmksa *cached(struct wlan *w)
{
	for (int i = 0; i < ARRAY_SIZE(w->pmksa); i++) {
		struct wpmksa *p = &w->pmksa[i];
		if (p->on && osal_ns() - p->t < PMKSA_NS &&
		    ether_addr_equal(p->bssid, w->ap->b.bssid) && !memcmp(p->tag, w->pmksa_tag, 32))
			return p;
	}
	return NULL;
}

static void store(struct wlan *w)
{
	struct wpmksa *p = cached(w);
	for (int i = 0; !p && i < ARRAY_SIZE(w->pmksa); i++)
		if (!w->pmksa[i].on)
			p = &w->pmksa[i];
	if (!p) {
		p = &w->pmksa[0];
		for (int i = 1; i < ARRAY_SIZE(w->pmksa); i++)
			if (w->pmksa[i].t < p->t)
				p = &w->pmksa[i];
	}
	p->on = true;
	p->t = osal_ns();
	ether_addr_copy(p->bssid, w->ap->b.bssid);
	memcpy(p->tag, w->pmksa_tag, 32);
	memcpy(p->pmk, w->sae.pmk, 32);
	memcpy(p->pmkid, w->sae.pmkid, 16);
}

void auth_forget_all(struct wlan *w)
{
	crypto_wipe(w->pmksa, sizeof(w->pmksa));
	crypto_wipe(w->pmksa_tag, 32);
}

static void drop(struct wlan *w)
{
	struct wpmksa *p = cached(w);
	if (p)
		crypto_wipe(p, sizeof(*p));
	w->pmksa_used = false;
}

void auth_bad_key(struct wlan *w)
{
	if (w->pmksa_used && w->ap)
		drop(w);
} /* the keys did not come about with a kept one */

/* ---- frames ---- */
static void send(struct wlan *w, u16 alg, u16 seq, u16 st, const u8 *d, size_t n)
{
	struct sk_buff *s;
	u8 *p;
	if (!sta_frame(w, &s, IEEE80211_STYPE_AUTH, 6 + n))
		return;
	p = skb_put(s, 6);
	put_unaligned_le16(alg, p);
	put_unaligned_le16(seq, p + 2);
	put_unaligned_le16(st, p + 4);
	if (n)
		skb_put_data(s, d, n);
	tx_mgmt(w, s);
}

static void send_commit(struct wlan *w)
{
	u8 b[SAE_COMMIT_MAX];
	size_t n = sae_write_commit(&w->sae, w->token, w->token_len, b);
	send(w, WLAN_AUTH_SAE, 1, w->sae.h2e ? WLAN_STATUS_SAE_HASH_TO_ELEMENT : 0, b, n);
}

static void send_confirm(struct wlan *w)
{
	u8 b[SAE_CONFIRM_LEN];
	size_t n = sae_write_confirm(&w->sae, b);
	if (n)
		send(w, WLAN_AUTH_SAE, 2, 0, b, n);
}

unsigned auth_ms(struct wlan *w)
{
	return w->auth ? 1000 : 300;
} /* an access point needs its time to calculate; Linux gives it even 2 s */

void auth_send(struct wlan *w)
{
	if (w->auth == AUTH_COMMIT)
		send_commit(w);
	else if (w->auth == AUTH_CONFIRM)
		send_confirm(w);
	else
		send(w, WLAN_AUTH_OPEN, 1, 0, NULL, 0);
}

/* the first frame; h2e: the access point can do hash to element. A network of 6 GHz always can */
int auth_begin(struct wlan *w, bool h2e)
{
	const struct wlan_join *j = &w->jn;
	struct wpmksa *p;
	int r;
	w->auth = AUTH_OPEN;
	w->token_len = 0;
	w->auth_again = 0;
	w->pmksa_used = false;
	w->h2e = h2e;
	if (!w->secure || w->supp.akm != AKM_SAE) {
		w->supp.own_len =
			w->secure ? supp_rsn_make(w->supp.own_rsn, w->supp.akm, w->supp.mfp, NULL)
				  : 0;
		auth_send(w);
		return 0;
	}
	tag(j, w->pmksa_tag);
	p = cached(w);
	w->supp.own_len = supp_rsn_make(w->supp.own_rsn, AKM_SAE, true, p ? p->pmkid : NULL);
	if (p) {
		memcpy(w->supp.pmk, p->pmk, 32);
		w->pmksa_used = true;
		auth_send(w);
		return 0;
	}
	if (h2e) {
		u8 pt[65];
		r = sae_derive_pt(j->ssid, j->ssid_len, j->pw, j->pw_len, NULL, pt)
			    ?: sae_prepare_commit(&w->sae, w->vif->addr, w->bssid, j->pw, j->pw_len,
						  pt);
		crypto_wipe(pt, 65);
	} else
		r = sae_prepare_commit(&w->sae, w->vif->addr, w->bssid, j->pw, j->pw_len, NULL);
	if (r)
		return -EINVAL;
	w->auth = AUTH_COMMIT;
	auth_send(w);
	return 0;
}

/* an authentication frame from the access point: AUTH_WAIT, AUTH_NEXT (our next frame is out, a new
 * time begins), AUTH_GOOD, or AUTH_BAD with why and code. What does not belong here is no reason to
 * give up: anybody can send it */
enum auth_result auth_got(struct wlan *w, u16 alg, u16 seq, u16 st, const u8 *p, unsigned n,
			  enum wlan_why *why, u16 *code)
{
	struct sae *s = &w->sae;
	u16 r;
	*why = WHY_AUTH_REFUSED;
	*code = st;
	if (w->auth == AUTH_OPEN) {
		if (alg != WLAN_AUTH_OPEN || seq != 2)
			return AUTH_WAIT;
		if (!st)
			return AUTH_GOOD;
		if (!w->pmksa_used)
			return AUTH_BAD;
		drop(w);
		return auth_begin(w, w->h2e) ? AUTH_BAD : AUTH_NEXT;
	}
	if (alg != WLAN_AUTH_SAE)
		return AUTH_WAIT;
	if (seq == 1 && w->auth == AUTH_COMMIT) {
		if (st == WLAN_STATUS_ANTI_CLOG_REQUIRED) { /* it is busy: the same commit again,
							       with its token */
			if (n < 2 || get_unaligned_le16(p) != SAE_GROUP || w->auth_again >= 5)
				return AUTH_WAIT;
			p += 2;
			n -= 2;
			if (s->h2e) {
				if (n < 3 || p[0] != WLAN_EID_EXTENSION || !p[1] || p[1] > n - 2 ||
				    p[2] != 93)
					return AUTH_WAIT;
				n = p[1] - 1;
				p += 3;
			}
			if (!n || n > SAE_TOKEN_MAX)
				return AUTH_WAIT;
			w->auth_again++;
			memcpy(w->token, p, n);
			w->token_len = n;
			send_commit(w);
			return AUTH_NEXT;
		}
		if (st == (s->h2e ? 0 : WLAN_STATUS_SAE_HASH_TO_ELEMENT))
			return AUTH_WAIT;
		if (st && st != WLAN_STATUS_SAE_HASH_TO_ELEMENT)
			return AUTH_BAD;
		r = sae_parse_commit(s, p, n);
		if (r) {
			w->rx_bad++;
			return AUTH_WAIT;
		} /* damaged, invented, or our own: hostap gives up at some of these, we go on
		     waiting for the right one */
		for (int i = 0; i + 1 < s->nrejected; i += 2)
			if (get_unaligned_le16(s->rejected + i) == SAE_GROUP)
				return AUTH_BAD; /* somebody talks for us: we never gave up this
						    group */
		if (sae_process_commit(s)) {
			*code = SAE_FAIL;
			return AUTH_BAD;
		}
		w->auth = AUTH_CONFIRM;
		w->auth_again = 0;
		send_confirm(w);
		return AUTH_NEXT;
	}
	if (seq == 1 && w->auth == AUTH_CONFIRM) {
		if ((!st || st == WLAN_STATUS_SAE_HASH_TO_ELEMENT) && n >= SAE_COMMIT_LEN &&
		    !memcmp(p + 2, s->peer, sizeof(s->peer)) && w->auth_again++ < 3)
			send_confirm(w);
		return AUTH_WAIT;
	} /* its commit again: it has not heard our confirm */
	if (seq == 2 && w->auth == AUTH_CONFIRM) {
		if (st) {
			*why = st == WLAN_STATUS_CHALLENGE_FAIL || st == SAE_FAIL
				       ? WHY_KEYS
				       : WHY_AUTH_REFUSED;
			return AUTH_BAD;
		}
		if (sae_check_confirm(s, p, n)) {
			w->rx_bad++;
			return AUTH_WAIT;
		}
		memcpy(w->supp.pmk, s->pmk, 32);
		store(w);
		crypto_wipe(s, sizeof(*s));
		w->auth = AUTH_OPEN;
		return AUTH_GOOD;
	}
	return AUTH_WAIT;
}

void auth_down(struct wlan *w)
{
	crypto_wipe(&w->sae, sizeof(w->sae));
	crypto_wipe(&w->jn, sizeof(w->jn));
	w->auth = AUTH_OPEN;
	w->token_len = 0;
	w->pmksa_used = false;
}
