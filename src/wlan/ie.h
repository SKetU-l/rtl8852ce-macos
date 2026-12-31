/* SPDX-License-Identifier: GPL-2.0-only */
/* Reading what strangers send: information elements and RSN descriptions. Everything points into
 * the caller's buffer; nothing is read outside it. */
#ifndef WLAN_IE_H
#define WLAN_IE_H
#include <shim.h>

struct wel {
	const u8 *d;
	u16 n;
}; /* the body of an element; d == 0: not there, or too short for what it is */

struct wlan_elems {
	struct wel ssid, rates, xrates, ds, tim, country, csa, ecsa, ht_cap, ht_op, vht_cap, vht_op,
		opmode, rsn, rsnx, wmm, wpa, he_cap, he_op, he_6g, he_spr, he_mu_edca, ext_cap,
		eht_cap, timeout;
	bool whole; /* the elements filled the buffer exactly; false: something was cut off at the
		       end */
};

void wlan_elems(const u8 *p, size_t n, struct wlan_elems *e);
#define RSNBIT(n) (1u << (n)) /* suites of OUI 00-0F-AC as bits; 31 stands for all others */

enum {
	CIPHER_TKIP = 2,
	CIPHER_CCMP = 4,
	CIPHER_BIP_CMAC = 6,
	AKM_8021X = 1,
	AKM_PSK = 2,
	AKM_PSK_SHA256 = 6,
	AKM_SAE = 8
};

#define RSN_MFPR 0x40
#define RSN_MFPC 0x80

struct rsn_info {
	u8 group, group_mgmt;
	u32 pairwise, akm;
	u16 caps;
}; /* bits of RSNBIT(); group: the number, 31 = another */

bool rsn_parse(const u8 *d, size_t n,
	       struct rsn_info *r); /* the body of the element, false: damaged */
#endif
