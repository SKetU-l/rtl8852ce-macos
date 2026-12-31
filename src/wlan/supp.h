/* SPDX-License-Identifier: GPL-2.0-only */
/* The station's side of the WPA2/WPA3 key handshakes (4-way and group), as a machine without
 * surroundings: a frame goes in, a reply and keys come out. */
#ifndef WLAN_SUPP_H
#define WLAN_SUPP_H
#include "ie.h"
#define SUPP_REPLY 512

struct supp_key {
	u8 tk[32];
	u8 len, idx;
	u8 rsc[6];
};

struct supp {
	/* given by the caller before the first frame */
	u8 aa[6], spa[6], pmk[32];
	u8 akm;
	bool mfp, group_tkip;
	u8 own_rsn[64];
	u8 own_len;
	u8 own_rsnx[8];
	u8 own_rsnx_len; /* whole elements, as sent in the association request */
	u8 ap_rsn[257], ap_rsnx[257];
	u16 ap_rsn_len, ap_rsnx_len; /* whole elements, as seen in beacons */
	/* its own */
	u8 anonce[32], snonce[32], ptk[48], tptk[48], replay[8];
	bool have_replay, have_snonce, tptk_ok, ptk_ok;
	struct supp_key gtk, igtk;
};

struct supp_out {
	u8 reply[SUPP_REPLY];
	u16 reply_len; /* to be sent first, with the key that is in use now */
	bool set_ptk, set_gtk, set_igtk,
		done; /* then these keys; done: the 4-way handshake is complete */
	struct supp_key ptk, gtk, igtk;
	u16 fail; /* fail: leave the network, with this reason code */
};

int supp_rsn_make(u8 *out, u8 akm, bool mfp,
		  const u8 *pmkid); /* our RSN element; its length; out: 64 bytes */
void supp_start(
	struct supp *s); /* a new association: forgets keys and counters, keeps what was given */
const char *supp_rx(struct supp *s, const u8 *p, size_t n,
		    struct supp_out *o); /* an EAPOL frame from the access point; returns 0, or why
					    it was ignored */
void supp_random(void *p, size_t n); /* tests can replace the random numbers */
extern void (*supp_random_hook)(void *p, size_t n);
#endif
