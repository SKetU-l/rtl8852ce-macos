/* SPDX-License-Identifier: GPL-2.0-only */
/* What passes between the portable driver and the kext. Plain C types: both worlds include it. */
#ifndef IFC_H
#define IFC_H
#define RTW_JOIN_MAGIC 0x4a6f696eu

struct rtw_net {
	unsigned char bssid[6], ssid_len, ssid[32], sec, mfp, gen;
	signed char signal;
	unsigned short freq;
	unsigned age_ms;
}; /* sec: 0 open 1 WEP 2 WPA1 3 WPA2 4 WPA2/3 5 WPA3 6 other; gen: 0, 4 n, 5 ac, 6 ax */

struct rtw_join {
	unsigned magic;
	unsigned char ssid_len, ssid[32], has_key, key[32];
}; /* key: the PMK, made from the password by the tool */

struct rtw_status {
	int on, scanning, state, wanted, link, why, code, error, freq, width, signal, restarts,
		keyfails, mended, roams, renewed[2];
	int ps;
	unsigned ps_lps, ps_low;
	unsigned long long ps_low_ms;
	unsigned long long since_ms;
	long rx_frames, rx_bytes, tx_sent, tx_acked, tx_dropped, rx_bad, rx_replay, irqs, looks,
		found;
	int tx_rate; /* 100 kbit/s */
	int tx_mcs /* -1: none */, tx_nss, tx_gi /* ns */, tx_kind /* 4 n, 5 ac, 6 ax */;
	long beacons;
	unsigned quiet_ms; /* beacons of our network since the join; since when nothing at all was
			      heard from it */
	unsigned char ssid_len, ssid[32], bssid[6];
	char country[4];
};
#ifdef __cplusplus
extern "C" {
#endif
/* the hardware step in parts, src/shim/portable.c */
int portable_probe(void *os), portable_open(void *os), portable_start(void),
	portable_scan(int kind), portable_close(void);
void portable_abort(void);
int shim_start(void);
void shim_stop(void);
#define IFC_SIZES                                                            \
	(sizeof(struct rtw_net) * 1000000 + sizeof(struct rtw_join) * 1000 + \
	 sizeof(struct rtw_status))
unsigned long portable_sizes(
	void); /* must equal IFC_SIZES of the caller: both were compiled with the same structures */
int portable_nets(struct rtw_net *n, int most), portable_join(const struct rtw_join *j),
	portable_leave(void), portable_scan_start(void);
void portable_status(struct rtw_status *s);
void portable_mac(unsigned char *a);
void *portable_tx_new(unsigned len, unsigned char **data);
int portable_tx(void *p);
int portable_tx_full(void); /* a whole ethernet frame; portable_tx always takes it */

/* for the native interface: one attempt to join, everything told through the hooks (called with the
 * driver's locks held: only take a note) */
struct rtw_bss {
	const unsigned char *ies;
	unsigned short ies_len, freq, interval, cap;
	int signal;
	unsigned age_ms;
	unsigned char bssid[6], ssid_len, ssid[32];
};

struct rtw_try {
	unsigned char ssid_len, ssid[32], bssid[6], has_key, key[32];
	unsigned char pw_len, pw[64], sae;
}; /* key: the PMK; pw: the password. sae: 0 WPA2 only, 1 WPA3 or WPA2, 2 WPA3 only */

struct rtw_caps {
	unsigned char ht[28], vht[14], he_mac[6], he_phy[11], he_mcs[8];
	unsigned char has_ht, has_vht, has_he;
}; /* ht, vht: whole elements of the 5 GHz band */

struct rtw_chan {
	unsigned short freq;
	unsigned char number, passive, radar, indoor;
};

struct portable_hooks {
	void (*state)(int state, int why, int code);
	void (*scanned)(int aborted);
	void (*anew)(int error);
};
extern const struct portable_hooks *portable_hooks;
#define RTW_NAMES                                                                                  \
	7 /* the card asks for at most 8 names in one search (RTW89_SCANOFLD_MAX_SSID); the first  \
	     is "any" */

struct rtw_name {
	unsigned char len, ssid[32];
};

int portable_stop(void),
	portable_scan_on(const struct rtw_name *names, int nn, int quiet,
			 const unsigned short *freqs, int nf),
	portable_try(const struct rtw_try *t), portable_ps(int level),
	portable_chans(struct rtw_chan *c, int most);
void portable_caps(struct rtw_caps *c),
	portable_limits(int no_wpa3, int no_wifi6, int no_6ghz); /* limits: before portable_start */
void portable_walk(void (*f)(void *arg, const struct rtw_bss *b), void *arg);
/* given by the system's side; not called any more after portable_close */
void net_link(int up);
void net_rx(const void *frame, unsigned len);
void net_room(void);
#ifdef __cplusplus
}
#endif
#endif
