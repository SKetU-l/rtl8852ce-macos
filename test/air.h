/* SPDX-License-Identifier: GPL-2.0-only */
/* The mock card's firmware (fw.c) and the networks around it (air.c). */
#ifndef AIR_H
#define AIR_H
#include "ap.h"
#include "../src/wlan/sae.h"
/* mock.c */
u32 *mock_reg(u32 off);
void mock_lock(void);
void mock_unlock(void);
u32 mock_rf(int path, int reg);
/* fw.c */
void mock_lps(int macid, bool on);
void fw_error(u32 err);
void fw_start(void);
void fw_stop(void);
void fw_reset(void);
void fw_command(const u8 *p, u32 n);
void fw_kick(void);

struct fw_rx {
	bool dec, icv_err, crc_err, no_ppdu;
	u16 rate;
	u8 bw, macid;
	int delay_ms;
	int say_len;
	u8 rssi;
}; /* how the card describes a frame; say_len: a wrong length */

void fw_rx_frame(const u8 *f, u32 n,
		 const struct fw_rx *how); /* a frame from the air goes to the driver */
void fw_c2h_raw(u32 cat, u32 cls, u32 func, const void *d, u32 n, u32 say);
void fw_c2h(u8 cls, u8 func, const void *d, u32 n);
void fw_raw(const void *d, u32 n, bool rpq); /* bytes for a ring buffer as they are */

struct fw_key {
	bool set;
	u8 type;
	u8 key[32];
};

extern struct fw_state {
	struct fw_key key[128];
	int tx_frames, tx_bad, rx_frames, rx_lost, scans, irqs, cmds, max_queue;
	bool scanning, hold_tx, no_scan_end, no_done;
	u8 tx_status;

	struct {
		u8 ch, band, npkt, pkt[8];
		bool probe;
	} list[64];

	int nlist;
	bool ampdu_seen, no_irq, lps, no_beacons;
	int lps_n; /* the card sleeps between the beacons; no_beacons: it keeps them for itself
		      meanwhile */
	int probes, chans[3], open5, open6,
		shortest; /* probe requests sent; channels visited; 5/6 GHz channels without "listen
			     first"; shortest stay */
} fw;

/* the channel the card's radio is tuned to, from what the driver wrote into it */
int fw_channel(int *band);

struct fw_tx {
	const u8 *f;
	u32 n;
	bool sec, agg;
	u8 cam, keyid, sectype, pn[6], macid, qsel;
	int rate;
};

/* air.c */
struct air_ap {
	bool on;
	int dbm;
	u8 bssid[6];
	char ssid[33];
	int ch, band;
	bool hidden, silent, deaf, qos, privacy;
	u8 akm;
	u8 group_cipher;
	int auth_status, assoc_status;
	bool refuse_ht, no_eapol, wrong_psk, drop_first;
	const char *psk;
	bool ht, vht, he;
	bool rsn_none;
	struct ap k;
	bool authed, assoced, open, ptk_on;
	u16 aid;
	u8 sta[6];
	u16 seq;
	u64 txpn, grppn, rxpn;
	int m_stage, m_try;
	u64 next_beacon, beacons, m_sent;
	u8 assoc_ie[512];
	u32 assoc_ie_len;
	int dropped;
	int rx_data, rx_eapol, deauths, probes, nulls;
	u8 tk_idx, tk[16];
	u64 clpn[16];
	int csa_ch, csa_left, csa_mode, csa_kind, csa_wrong;
	int overtook, overtook_data;
	bool re; /* tk: the pairwise key it uses now; k.ptk is the newest one agreed on */
	u8 last[2400];
	u32 last_len;
	u64 tsf0;
	u8 pad_ie[300];
	int pad_len;
	/* WPA3, protected management frames: air_sec */
	u8 mfp /* 0 no, 1 can, 2 must */;
	u32 akms;
	bool h2e;
	const char *sae_pw;
	struct sae sae;
	bool sae_have, sae_done;
	int sae_busy, sae_tokens /* came with the right one */, sae_commits, sae_confirms,
		lose_commit, lose_confirm, sae_quiet /* says nothing to a wrong confirm */;
	u8 sae_status;
	u16 sae_rc;
	bool pmkid_have, open_auth;
	u8 pmkid[16], sae_pmk[32];
	int pmkid_used, pmkid_unknown, comeback, waits;
	u8 ax /* Wi-Fi 6: 1 on, 2 wrong rates, 3 no operation element, 4 only our own streams
		 missing */
		;
	int width /* 160: else 80 */;
	u8 color, mu_count;
	bool ax_ok /* our station came as one */;
	u16 ba_want;
	u8 macid, power;
	int htc;
	struct air_ap *tells /* the network on 6 GHz it tells of */,
		*speaks /* the one whose beacon it carries */,
		*in /* the one in whose beacon it is */;
	int told_active;
	u64 txmpn, rxmpn, txipn;
	int robust, sq_asked, sq_answered, sq_deaf;
	u16 sq_id;
	int ba_mode;
	u32 ba_on;
	int ba_asked, ba_deleted, agg, amsdu, gaps;
	u16 ba_next;
	u8 ba_token;
	u16 ba_size;
	u16 qseq, vseq;
	bool ba_rx;
	int ba_rx_status;
	void (*sink)(struct air_ap *a, const u8 *d,
		     u32 n); /* ba_mode: 0 agrees, 1 refuses, 2 says nothing, 3 agrees without
				A-MSDU; sink: every packet from the station */
};

void air_addba(struct air_ap *a, u16 ssn, u16 size, u16 policy);
void air_delba(struct air_ap *a, bool initiator);
void air_bar(struct air_ap *a, u16 ssn);
void air_mpdu(struct air_ap *a, u16 seq, u64 pn, const void *d, u32 n, bool retry);
#define AIR_MAX 12
extern struct air_ap air[AIR_MAX];
void air_rate(struct air_ap *a, int mode, int mcs, int nss, int gi,
	      int bw); /* the card reports with which rate it sends to it; mode 1 HT, 2 VHT, 3 HE */
void air_reset(void);
struct air_ap *air_add(const char *ssid, const char *psk, int ch, int band, u8 akm);
void air_scan(int ch, int band, const u8 *probe,
	      u32 n); /* the card listens here; probe: the request it sends (0: it only listens) */
void air_tx(const struct fw_tx *t);
void air_tick(void);
size_t air_beacon(struct air_ap *a, u8 *f, bool resp);
void air_data(struct air_ap *a, const u8 *dst, const u8 *src, u16 type, const void *d,
	      u32 n); /* the network sends an ethernet frame */
void air_send(struct air_ap *a, const u8 *f, u32 n, bool dec);
void air_rekey(struct air_ap *a);
void air_rekey_pair(struct air_ap *a);
void air_csa(struct air_ap *a, int ch, int count, int mode,
	     int kind); /* kind: 0 the short element, 1 the extended one, 2 a frame of its own */
void air_deauth(struct air_ap *a, u16 reason, bool disassoc);
size_t air_hdr(struct air_ap *a, u8 *f, u16 fc, const u8 *da);

enum { SEC_SAE = 1, SEC_MIXED, SEC_PSK_CAN, SEC_PSK256_MUST, SEC_PSK_MUST };

void air_sec(struct air_ap *a, int kind, bool h2e); /* after air_add with a password */
void air_child(struct air_ap *big, struct air_ap *a,
	       int index); /* a is told only in the beacons of big */
void air_mgmt(
	struct air_ap *a, u8 *f,
	u32 n); /* to our station: protected when it has to be; f has room for 16 bytes more */
void air_leave_all(struct air_ap *a, u16 why,
		   int forge); /* a farewell to everybody. forge: 0 right, 1 without a check sum, 2
				  wrong check sum, 3 an old number */
void air_forge(struct air_ap *a, u16 why, bool dis); /* an unprotected farewell in its name */
void air_query(struct air_ap *a);
#endif
