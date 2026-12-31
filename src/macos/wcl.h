/* SPDX-License-Identifier: GPL-2.0-only */
/* What IO80211Family of macOS 26.7.4 ("WCL") sends to the driver and expects from it: requests and
 * messages, their lengths and fields. Above: Native.cpp, the classes. Below: src/shim/ifc.h, the
 * portable driver.
 *
 * wcl.c runs inside the gate of the family's work queue: it never waits and never takes a lock of
 * the driver. nat.c has a thread of its own for what takes time, and enters the gate only to tell
 * the result. */
#ifndef WCL_H
#define WCL_H
#include "../shim/ifc.h"
#include "../shim/osal.h"
typedef unsigned char nu8;
typedef unsigned short nu16;
typedef unsigned int nu32;
typedef unsigned long long nu64;
#define NOK 0
#define NERR 0xe00002bcu
#define NNOMEM 0xe00002bdu
#define NBADARG 0xe00002c2u
#define NUNSUPP 0xe00002c7u
#define NBUSY 0xe00002d5u
#define NOFFLINE 0xe00002d7u
#define NNOTREADY 0xe00002d8u
#define NNOTPERM 0xe00002e2u
#define NTIMEOUT 0xe00002d6u
#define NABORTED 0xe00002ebu

/* messages to macOS. Exact lengths, else it refuses them; T: a mistake here is a panic on purpose
 */
enum {
	WM_LQM = 39,
	WM_RESET = 49 /* u32, 0 begin or 1 done; T anything else */,
	WM_AVAILABLE = 55,
	WM_BSS = 201,
	WM_DEAUTH = 203 /* T without data */,
	WM_ASSOC = 211,
	WM_BEACON = 212,
	WM_CONNECTED = 213,
	WM_ABORTED = 214,
	WM_LINK = 216,
	WM_COUNTRY = 224 /* without data: WCL fetches the channels again
			    (WCLConfigManager::countryCodeChanged) */
	,
	WM_SCANDONE = 237
};

#define PK __attribute__((packed))

struct PK wm_available {
	nu32 version, r0, available, r1, reason, sub;
	nu8 r2[0xf8 - 24];
};

struct PK wm_bss {
	nu32 ies;
	nu16 spec;
	nu8 ssid[32], ssid_len, chan, r0, bssid[6], r1;
	int rssi;
	short noise, snr;
	nu16 interval, cap;
	nu32 index, flags;
}; /* the elements follow */

#define WBF_ALWAYS 1 /* take it even when it is weaker than before */
#define WBF_SSID 2
#define WBF_RSSI 0x4000
#define WM_IES_MAX 0x800

struct PK wm_assoc {
	nu16 status, reason;
	nu8 mlo, bssid[6], r;
	nu32 a[2];
	int st, why;
};

struct PK wm_peer {
	nu8 bssid[6];
	nu16 r;
	int st, why;
};

struct PK wm_beacon {
	nu16 status, reason;
	struct wm_peer p;
};

struct PK wm_connected {
	nu16 status, reason;
	struct wm_peer p[10];
};

struct PK wm_link {
	nu8 bssid[6], up, asleep;
	nu32 reason;
	int rssi;
};

/* the link's quality. WCL leaves a network when for 60 s nobody told it of a beacon
 * (WCLNetManager::handleLqmUpdate, assocTimerAction): it hears of them only here */
struct PK wm_lqm {
	nu8 rssi_ok, r0[3];
	int rssi;
	nu8 r1[3], snr_ok;
	short snr;
	nu8 noise_ok, r2;
	short noise;
	nu8 r3[0x28 - 0x12];
	nu32 beacons, due;
	nu8 beacons_ok, r4[0x1d8 - 0x31], is_new, counted, r5[2];
};

struct PK wm_deauth {
	int st, why;
	nu16 reason;
	nu8 bssid[6], deauth, r[3];
};

struct PK wq_channels {
	struct PK {
		nu16 spec;
		nu8 r[4], chan, flags;
	} c[400];

	nu16 count;
	nu8 country[3], six;
};

struct PK wq_channels2 {
	nu8 r0[8], country[4];
	nu16 count, spec[400];
	nu8 chan[400], indoor[400], dfs[400], passive[400], w40[400], w80[400], r1[2];
	nu32 fwspec[400], bits[400];
	nu8 r2[0x2720 - 0x1910];
};

struct PK wq_scan {
	nu32 id;
	nu8 own_mac, r0[3];
	nu32 home, r4, bss_type;
	nu8 bssid[6], r1[2];
	nu32 ssid_len;
	nu8 ssid[32];
	nu32 type, flags, active_ms, passive_ms, r2, count;

	struct PK {
		nu32 version, chan, flags;
	} c[400];

	nu32 nnames;

	struct PK {
		nu32 version, len;
		nu8 ssid[32], r[16];
	} n[10];

	nu32 short_ssid;
}; /* n: names to ask for beside; an empty one means any network (Apple80211Scan,
      AppleBCMWLANScanAdapter::startScan) */

struct PK wq_key {
	nu32 version, len, cipher;
	nu16 flags, index;
	nu8 key[64], r[0x94 - 0x50];
}; /* cipher (ciphertype2str): 6 PMK, 7 a kept PMK, 10 the password itself, as Apple gives it to its
      cards for SAE; at most 64 bytes (WCLJoinRequest::checkValidationForApple80211Key) */

#define WKEY_PMK 6
#define WKEY_PMKSA 7
#define WKEY_PWD 10
#define WAUTH_PSK (1u << 3 | 1u << 10) /* the bits of "upper": WPA2 PSK, PSK with SHA-256 */
#define WAUTH_SAE (1u << 12)
/* "allow" of a join with SAE: which networks of the name may be taken
 * (IO80211BSSBeacon::isOnRSNNetwork). Without WALLOW_EXT only those with nothing but SAE */
#define WALLOW_EXT (1u << 30)
#define WALLOW_PSK (1u << 2) /* WPA2 beside it, or alone */
#define WALLOW_SAE (1u << 8)

struct PK wq_join {
	nu8 r0[0x0c];
	nu16 mode;
	nu8 r1[2];
	nu32 lower, upper, upper_ext, ssid_len;
	nu8 ssid[32];
	struct wq_key key;
	nu16 rsn_len;
	nu8 rsn[257], r2[0x1ec - 0x1d7];
	nu32 pmk_len;
	nu8 pmk[32];
	nu32 allow;
	nu32 count; /* pmk: beside a password (AppleBCMWLANJoinAdapter::performJoin -> setKey) */

	struct PK {
		nu8 pref, r;
		nu16 x;
		nu8 bssid[6], alt[6];
		nu16 spec;
	} c[10];

	nu8 r3[0x6f8 - 0x2cc];
};

#define WSZ(t, n) _Static_assert(sizeof(struct t) == n, #t)
#define WAT(t, f, n) _Static_assert(__builtin_offsetof(struct t, f) == n, #t "." #f)
#ifndef __cplusplus
WSZ(wm_available, 0xf8);
WAT(wm_available, available, 8);
WAT(wm_available, reason, 0x10);
WSZ(wm_bss, 0x44);
WAT(wm_bss, ssid_len, 0x26);
WAT(wm_bss, bssid, 0x29);
WAT(wm_bss, rssi, 0x30);
WAT(wm_bss, interval, 0x38);
WAT(wm_bss, flags, 0x40);
WSZ(wm_assoc, 0x1c);
WAT(wm_assoc, bssid, 5);
WAT(wm_assoc, st, 0x14);
WSZ(wm_beacon, 0x14);
WSZ(wm_connected, 0xa4);
WAT(wm_connected, p[0].st, 0xc);
WSZ(wm_link, 0x10);
WAT(wm_link, up, 6);
WAT(wm_link, rssi, 0xc);
WSZ(wm_lqm, 0x1dc);
WAT(wm_lqm, rssi, 4);
WAT(wm_lqm, snr, 0xc);
WAT(wm_lqm, noise, 0x10);
WAT(wm_lqm, beacons, 0x28);
WAT(wm_lqm, beacons_ok, 0x30);
WAT(wm_lqm, is_new, 0x1d8);
WSZ(wm_deauth, 0x14);
WAT(wm_deauth, reason, 8);
WAT(wm_deauth, deauth, 0x10);
WSZ(wq_channels, 0xc86);
WAT(wq_channels, count, 0xc80);
WAT(wq_channels, country, 0xc82);
WSZ(wq_channels2, 0x2720);
WAT(wq_channels2, count, 0xc);
WAT(wq_channels2, passive, 0x7de);
WAT(wq_channels2, fwspec, 0xc90);
WAT(wq_channels2, bits, 0x12d0);
WSZ(wq_scan, 0x1550);
WAT(wq_scan, bssid, 0x14);
WAT(wq_scan, ssid_len, 0x1c);
WAT(wq_scan, type, 0x40);
WAT(wq_scan, count, 0x54);
WAT(wq_scan, c, 0x58);
WAT(wq_scan, nnames, 0x1318);
WAT(wq_scan, n[0].ssid, 0x1324);
WAT(wq_scan, short_ssid, 0x154c);
WSZ(wq_key, 0x94);
WSZ(wq_join, 0x6f8);
WAT(wq_join, lower, 0x10);
WAT(wq_join, ssid, 0x20);
WAT(wq_join, key.len, 0x44);
WAT(wq_join, key.key, 0x50);
WAT(wq_join, rsn_len, 0xd4);
WAT(wq_join, pmk_len, 0x1ec);
WAT(wq_join, pmk, 0x1f0);
WAT(wq_join, allow, 0x210);
WAT(wq_join, count, 0x214);
WAT(wq_join, c[0].bssid, 0x21c);
WAT(wq_join, c[0].spec, 0x228);
#endif
/* the requests, by Apple's numbers */
enum {
	WQ_CHANNEL = 4,
	WQ_POWERSAVE = 5,
	WQ_TXPOWER = 7,
	WQ_RATE = 8,
	WQ_CARD_CAPS = 12,
	WQ_OP_MODE = 15,
	WQ_RSSI = 16,
	WQ_POWER = 19,
	WQ_SUP_CHANNELS = 27,
	WQ_DRIVER_VERSION = 43,
	WQ_HARDWARE_VERSION = 44,
	WQ_COUNTRY = 51,
	WQ_GUARD = 55,
	WQ_MCS = 57,
	WQ_HT_CAPS = 154,
	WQ_MCS_VHT = 195,
	WQ_CHANNELS_INFO = 207,
	WQ_VHT_CAPS = 214,
	WQ_HE_CAPS = 570,
	WQ_HW_SUP_CHANNELS = 254,
	WQ_NSS = 353,
	WQ_HW_ADDR = 359,
	WQ_LEAVE = 425,
	WQ_LOW_LATENCY = 427,
	WQ_BSS_INFO = 433,
	WQ_TRAFFIC = 434,
	WQ_SCAN_ABORT = 435,
	WQ_JOIN_ABORT = 438,
	WQ_SCAN = 441,
	WQ_JOIN = 442,
	WQ_SCAN_TIMES = 446,
	WQ_CHANNELS = 449,
	WQ_LINK_STATE = 454,
	WQ_BSS_MORE = 460,
	WQ_FAST_LANE = 502,
	WQ_MOST = 600
};

struct wreq {
	nu16 cmd;
	nu8 set;
	nu32 len;
	const char *name;
}; /* len: what the driver may read or write; 0 = not known */
extern const struct wreq wcl_requests[];
extern const int wcl_nrequests;
#define NAT_BSS_MAX (sizeof(struct wm_bss) + WM_IES_MAX)

enum {
	LV_OFF,
	LV_VISIBLE,
	LV_SCAN,
	LV_JOIN
}; /* 1: macOS sees the card, the radio stays off; 2: on, off, looking for networks; 3: joining */

struct nat_os { /* what Native.cpp (or the test) gives */
	void *arg;
	void (*gate)(void *arg, void (*f)(void *x),
		     void *x); /* runs f inside the gate; only from the worker */
	int (*post)(void *arg, nu32 msg, const void *d, nu32 len); /* only inside the gate */
	void (*wake)(void *arg); /* the worker, from anywhere */
	void (*link)(void *arg, int up, nu32 mbit); /* the network interface; inside the gate */
	int (*card)(void *arg, int open); /* portable_open and portable_close with all they need;
					     from the worker */
	nu64 (*ms)(void *arg);
	int (*battery)(void *arg); /* 1: the Mac runs on its battery; from the worker */
};

enum { NE_STATE, NE_SCANNED, NE_ANEW };

struct nat_ev {
	nu8 what;
	int a, b, c;
	nu32 seq;
};

struct nat {
	struct nat_os os;
	int level;
	nu8 mac[6];
	/* inside the gate */
	nu32 want, said;
	nu8 on, failed;
	char country[4], air_country[4];
	struct rtw_chan ch[128];
	int nch;
	struct rtw_caps caps;
	int scanning;

	struct {
		int start, stop, quiet, nf;
		int nn;
		struct rtw_name names[RTW_NAMES];
		nu16 f[128];
	} sc;

	int joining, joined, linked, assoc, keyed, bss_given, leave, join;
	nu32 seq;
	struct rtw_try try_;
	nu64 t_link;
	nu8 bss[NAT_BSS_MAX];
	nu32 bss_len;
	struct rtw_status st;
	int mended, roams, renewed[2];
	nu32 mac_ps;
	long told;
	nu64 t_lqm;
	int told_rssi;
	nu32 asked[WQ_MOST], refused[WQ_MOST], unknown, posted[256], post_failed, bad_len;
	int quiet, told_scans;
	/* the worker's own */
	nu8 open;
	nu32 ev_seq;
	nu64 t_walk, t_status, t_chans, t_left;
	int scan_running;
	nu32 scan_seq;
	nu8 *batch;
	nu32 batch_len[8];
	int batch_n;
	struct rtw_chan wch[128];
	int wnch;
	struct rtw_caps wcaps;
	/* 5 GHz channels where the card may only listen: when each was searched last; left out of
	 * this search, and in it */
	nu64 heard[256];
	nu16 left[128], listened[128];
	int nleft, nlistened;
	/* the Mac's sleep: written by any thread under el, decided by the worker (nat.c) */
	volatile nu8 nap, napped, word, tree, went, hint;
	nu64 t_nap, t_word, t_tree, t_awake;
	int naps;
	/* between the station's threads and the worker */
	osal_mutex *el;
	struct nat_ev ev[64];
	nu32 ew, er, elost;
};
#ifdef __cplusplus
extern "C" {
#endif
/* gate side. data: exactly the length of the table; 0 or an IOKit error */
unsigned wcl_request(struct nat *n, int cmd, int set, void *data);
void wcl_ask(struct nat *n, int cmd); /* counts a request that macOS is about to make */
const char *wcl_name(int cmd);
int wcl_summary(struct nat *n, char *to, int size); /* what macOS asked for so far */
int wcl_mac_ok(const nu8 *a);
unsigned wcl_set_mac(struct nat *n, const nu8 *a);
nu32 wcl_filter_ies(nu8 *p,
		    nu32 n); /* WPA2/WPA3 mixed: without WPA3, when it is switched off (nat_can) */
/* used by nat.c, inside the gate */
void wcl_bss_msg(struct wm_bss *m, const struct rtw_bss *b);
void wcl_powered(struct nat *n, int ok);
void wcl_off(struct nat *n);
void wcl_scan_end(struct nat *n, nu32 status);
void wcl_moved(struct nat *n, const nu8 *bss, nu32 len, const struct rtw_status *t);
void wcl_state(struct nat *n, const struct nat_ev *e, const nu8 *bss, nu32 len);
void wcl_anew(struct nat *n, int error);
void wcl_tick(struct nat *n);
void wcl_quality(struct nat *n);
int wcl_post(struct nat *n, nu32 msg, const void *d, nu32 len);
/* worker side */
int nat_init(struct nat *n, const struct nat_os *os, int level, const nu8 *mac);
void nat_free(struct nat *n);

enum { CAN_WPA3 = 1, CAN_HE = 2, CAN_6GHZ = 4 };

extern int nat_can; /* what macOS is told that we can do, and what is done; decided when the radio
		       is switched on */
extern int nat_power; /* power saving: 0 never, 1 between the beacons, 2 with the card's own low
			 power states, 3 = 2 on battery, 0 on the charger */
int nat_run(struct nat *n); /* does what there is to do; returns the milliseconds until it wants to
			       be called again, whether woken or not */

enum { NS_SLEEP, NS_AWAKE, NS_TREE_DOWN, NS_TREE_UP };

void nat_sleep(struct nat *n,
	       int what); /* from any thread: the Mac is about to sleep; is awake again; macOS
			     switched the power of our interface off, on. After NS_SLEEP wait for
			     n->napped before the sleep may go on */
void nat_end(struct nat *n); /* the card off and closed; no request may come any more */
void nat_note(struct nat *n, int what, int a, int b, int c); /* from any thread, with any lock */
#ifdef __cplusplus
}
#endif
#endif
