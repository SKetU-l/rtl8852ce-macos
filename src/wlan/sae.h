/*
 * Simultaneous authentication of equals
 * Copyright (c) 2012-2013, Jouni Malinen <j@w1.fi>
 *
 * This software may be distributed under the terms of the BSD license.
 * See LICENSE.hostap for more details.
 *
 * From hostap 2.11 (src/common/sae.h), cut down to what a WPA3-Personal station needs: group 19
 * (P-256), AKM 8, both ways of making the password element. Everything has a fixed size, nothing is
 * allocated.
 */
#ifndef WLAN_SAE_H
#define WLAN_SAE_H
#include <shim.h>
#define SAE_GROUP 19
#define SAE_LEN 32 /* of the prime, the order, the hash */
#define SAE_COMMIT_LEN (2 + 3 * SAE_LEN)
#define SAE_CONFIRM_LEN (2 + SAE_LEN)
#define SAE_TOKEN_MAX 253 /* what fits into the token container element with its number */
#define SAE_COMMIT_MAX (SAE_COMMIT_LEN + 3 + SAE_TOKEN_MAX)
#define SAE_SILENTLY_DISCARD 65535
#define SAE_FAIL 1 /* WLAN_STATUS_UNSPECIFIED_FAILURE */
#define SAE_PW_MAX 128

struct sae {
	u8 pwe[65], rand[SAE_LEN], own[3 * SAE_LEN],
		peer[3 * SAE_LEN]; /* points as 04 x y; own, peer: scalar, element x, y */
	u8 kck[SAE_LEN], pmk[SAE_LEN], pmkid[16], rejected[32];
	u8 nrejected;
	bool ready, have_peer, keys, h2e;
	u16 send_confirm, rc;
};

/* hash to element: once for a network and password; 0, or -1 */
int sae_derive_pt(const u8 *ssid, size_t ssid_len, const u8 *pw, size_t pw_len,
		  const char *identifier, u8 pt[65]);
int sae_derive_pwe_from_pt(const u8 pt[65], const u8 *addr1, const u8 *addr2, u8 pwe[65]);
/* hunting and pecking: for each pair of addresses */
int sae_derive_pwe(const u8 *addr1, const u8 *addr2, const u8 *pw, size_t pw_len, u8 pwe[65]);
/* the exchange. pt == NULL: hunting and pecking */
int sae_prepare_commit(struct sae *s, const u8 *own, const u8 *peer, const u8 *pw, size_t pw_len,
		       const u8 *pt);
int sae_commit_with(struct sae *s, const u8 rand[SAE_LEN],
		    const u8 mask[SAE_LEN]); /* for sae_prepare_commit and the tests */
size_t sae_write_commit(const struct sae *s, const u8 *token, size_t token_len,
			u8 *out); /* at most SAE_COMMIT_MAX */
u16 sae_parse_commit(struct sae *s, const u8 *d,
		     size_t n); /* 0, a status code, or SAE_SILENTLY_DISCARD */
int sae_process_commit(struct sae *s); /* makes the keys */
size_t sae_write_confirm(struct sae *s, u8 out[SAE_CONFIRM_LEN]);
int sae_check_confirm(struct sae *s, const u8 *d, size_t n);
#endif
