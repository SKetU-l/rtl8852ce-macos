/* SPDX-License-Identifier: GPL-2.0-only */
/* The access point's side of the key handshakes, for tests. */
#include "../src/wlan/supp.h"

struct ap {
	u8 aa[6], spa[6], pmk[32], akm;
	bool mfp;
	u8 rsn[64], rsnx[8];
	int rsn_len, rsnx_len;
	u8 anonce[32], ptk[48], gtk[16], igtk[16], rsc[8];
	int gtk_idx, igtk_idx;
	u8 ipn[6];
	u64 replay;
	int bad;
};

void ap_init(struct ap *a, u8 akm, bool mfp);
size_t ap_msg1(struct ap *a, u8 *f);
size_t ap_msg3(struct ap *a, u8 *f);
size_t ap_group(struct ap *a, u8 *f);
int ap_rx(struct ap *a, const u8 *f,
	  size_t n); /* 2, 4, 6 = good message 2, 4 or group message 2; -1 = wrong */
void ap_force(struct ap *a, const u8 *msg2); /* goes on although the signature is wrong */
