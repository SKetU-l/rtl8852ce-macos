/* SPDX-License-Identifier: GPL-2.0-only */
/* Our small 802.11 station layer: it stands where Linux has mac80211 and cfg80211, for one card and
 * one station interface. Above it: wlan_* calls (native macOS glue, or the user-space tests). Below
 * it: rtw89 through struct ieee80211_ops. Locks: the wiphy lock around everything that changes the
 * connection; w->l (leaf, short) for lists and queues. Received frames come on the driver's receive
 * thread: data goes straight up, what changes the connection is queued to the wiphy worker. */
#ifndef WLAN_H
#define WLAN_H
#include <net/mac80211.h>
#include "ie.h"
#include "../shim/ifc.h"
#include "supp.h"
#include "sae.h"

enum wlan_state { WLAN_DOWN, WLAN_IDLE, WLAN_AUTH, WLAN_ASSOC, WLAN_KEYS, WLAN_RUN };

enum wlan_why {
	WHY_NONE,
	WHY_ASKED,
	WHY_NO_ANSWER,
	WHY_AUTH_REFUSED,
	WHY_ASSOC_REFUSED,
	WHY_KEYS,
	WHY_SENT_AWAY,
	WHY_LOST,
	WHY_CARD,
	WHY_MOVED
}; /* MOVED: the access point goes to another channel (csa_freq) */

struct wlan_events { /* called without the wiphy lock, except state: with it */
	void *arg;
	void (*scan)(void *arg, bool aborted);
	void (*state)(void *arg, enum wlan_state s, enum wlan_why why, u16 code);
	void (*rx)(void *arg, struct sk_buff *skb); /* an ethernet frame; the receiver frees it */
	void (*tx_room)(void *arg); /* after wlan_send said -ENOBUFS */
};

struct wlan_net {
	u8 bssid[6], ssid[32], ssid_len;
	u16 freq;
	u8 band;
	s8 signal;
	u16 beacon_int, cap;
	u32 age_ms;
	bool privacy, has_rsn, has_wpa, wmm, ht, vht, he, failed;
	struct rsn_info rsn;
	const u8 *ies;
	u16 ies_len; /* ies: only during the callback */
};

struct wlan_join {
	u8 ssid[32], ssid_len;
	bool has_bssid;
	u8 bssid[6];
	bool has_pmk;
	u8 pmk[32];
	u8 pw_len, pw[SAE_PW_MAX];
	bool sae_only, no_sae; /* the password, for SAE; without a PMK also for WPA2. sae_only: not
				  WPA2, even if the network has it */
	bool re;
	u8 from[6];
}; /* re: coming over from the access point "from" of the same network, which is not told (the new
      one tells it) */

struct wbss {
	struct list_head l;
	struct cfg80211_bss b;
	struct cfg80211_bss_ies *ies;
	u64 seen;
	u8 ssid[32], ssid_len;
	bool probed;
	u16 freq;
	u8 band;
	u64 failed;
	bool from_other;
	u8 from[6], index, most; /* described in the beacons of "from", which speaks for several
				    networks (multi.c) */
};

struct wheard {
	const u8 *bssid, *from;
	const u8 *ie;
	size_t n;
	struct ieee80211_channel *ch;
	u64 tsf;
	u16 interval, cap;
	s8 signal;
	bool probed;
	u8 index, most;
}; /* a network, as heard */

struct wsix {
	u8 bssid[6];
	u16 freq;
	u32 name;
	bool has_name, active;
}; /* a network on 6 GHz that others told of */

#define WSIX_MAX 32 /* failed: when joining it, or the connection to it, last came to a bad end */
#define WBSS_MAX 200
struct wba_rx;

struct wba_tx {
	u8 st, token;
	int tries;
	bool want, stop, amsdu;
	u16 ssn;
	u64 asked;
}; /* ba.c */

struct wtxq {
	struct list_head sched;
	bool on, hold;
	u8 ac;
	u32 round, bytes;
	struct sk_buff_head q;
	u16 seq;
	struct ieee80211_txq t;
};

#define txq_wtxq(x) container_of(x, struct wtxq, t)
#define WTXQ_MAX 512
#define TXM_PLAIN \
	1 /* skb->mark: sent without encryption although there may be a key (key handshake) */
#define TXM_PROBE 2 /* is the access point still there? */

struct wkey {
	struct ieee80211_key_conf *c;
	bool in_hw;
	u64 pn[IEEE80211_NUM_TIDS + 2];
};

#define PN_MGMT (IEEE80211_NUM_TIDS + 1) /* protected management frames count by themselves */

struct wpmksa {
	bool on;
	u8 bssid[6], tag[32], pmk[32], pmkid[16];
	u64 t;
}; /* auth.c */

enum auth_step { AUTH_OPEN, AUTH_COMMIT, AUTH_CONFIRM };

enum auth_result { AUTH_WAIT, AUTH_NEXT, AUTH_GOOD, AUTH_BAD };

enum mfp_verdict { MFP_DROP, MFP_GOOD, MFP_FORGED }; /* FORGED: a farewell that nobody signed */

#define RXM_FORGED 2 /* skb->mark of a management frame for the worker */

struct wlan {
	struct ieee80211_hw hw;
	const struct ieee80211_ops *ops;
	bool registered, running;
	struct regulatory_request reg;
	struct wiphy_work reg_wk;
	spinlock_t wk_lock;
	struct list_head wk_list;
	struct work_struct wk;
	spinlock_t l;
	struct wlan_events ev;
	enum wlan_state state;
	u8 mac[6];
	struct ieee80211_vif *vif;
	struct ieee80211_sta *sta;
	struct ieee80211_chanctx_conf *ctx;
	bool active;
	/* scan.c */
	struct list_head bss;
	int nbss;
	u64 scan_began, scan_heard;
	u16 only[128];
	int nonly;
	bool scanning, scan_aborted, scan_six, scan_listen, scan_quiet, rf_off, broken;
	struct ieee80211_scan_request *scan;
	struct cfg80211_ssid scan_ssid[1 + RTW_NAMES];
	int nnames;
	u8 *scan_buf;
	struct wiphy_work scan_done;
	struct wiphy_delayed_work scan_late;
	/* sta.c */
	struct supp supp;
	struct supp_out so;
	bool secure, wme, port, he;
	u8 beaconer[6]; /* who sends the beacons of our network: itself, or the one that speaks for
			   it */
	u32 bcn;
	struct wiphy_work bcn_wk;
	struct cfg80211_bss_ies *bcn_ies;
	int bcn_changes;
	u8 bssid[6];
	struct wlan_join jn;
	struct wbss *ap;
	u8 *assoc;
	size_t assoc_len;
	int tries;
	u16 aid, listen;
	struct wiphy_delayed_work timer, watch;
	struct sk_buff_head rxq;
	struct wiphy_work rx_wk, leave_wk;
	enum wlan_why leave_why;
	u64 last_rx;
	long beacons;
	int probes;
	int probe_ok;
	bool m1_seen;
	struct wiphy_delayed_work csa_wk;
	u16 csa_freq;
	bool csa;
	struct wkey *ptk, *gtk[4], *igtk[2];
	/* auth.c, mfp.c */
	struct sae sae;
	enum auth_step auth;
	u8 token[SAE_TOKEN_MAX];
	u16 token_len;
	int auth_again;
	bool h2e, pmksa_used;
	struct wpmksa pmksa[4];
	u8 pmksa_tag[32];
	int comeback, backs;
	u8 left_cc[2];
	u64 left_t;
	bool mfp;
	struct wiphy_delayed_work sq_wk;
	u8 sq_id[8][2];
	int sq_n, sq_good;
	u64 sq_t, sq_last;
	long rx_protected, rx_unprot;
	/* tx.c */
	struct list_head sched[4];
	u32 round[4];
	bool stopped, rekey, hush, full;
	u16 seq;
	long tx_sent, tx_acked, tx_dropped;
	int renewed[2];
	bool ps;
	u64 ps_off;
	/* ba.c */
	struct wba_tx btx[8];
	struct wba_rx *brx[8];
	u8 ba_token;
	u32 ba_told, ba_tell;
	struct wiphy_work ba_wk;
	struct wiphy_delayed_work ba_late;
	struct delayed_work ro_wk;
	long rx_ordered, rx_late, rx_oldkey, rx_missing, tx_amsdu;
	/* rx.c */
	u16 dup[IEEE80211_NUM_TIDS + 1];
	long rx_ok, rx_bad, rx_dup, rx_replay, rx_plain;
};

#define hw_to_wlan(h) container_of(h, struct wlan, hw)
#define wiphy_wlan(p) (*(struct wlan **)(p)->priv)
extern struct wlan *wlan_the; /* the card, after ieee80211_register_hw */

/* the upper side. 0 or a negative error number */
int wlan_up(struct wlan *w, const struct wlan_events *ev);
void wlan_down(struct wlan *w);
#define WSCAN_6GHZ 1 /* 6 GHz as well, when the country allows it */
#define WSCAN_QUIET 4 /* only listening, on all channels asked for */
#define WSCAN_LISTEN24                                                                            \
	2 /* only 2.4 GHz, only listening: nothing is sent; longer than a beacon interval on each \
	     channel */
int wlan_scan(struct wlan *w, const u8 *ssid, u8 ssid_len,
	      int what); /* all channels; ssid: also asks for this name (hidden networks) */
int wlan_scan_names(struct wlan *w, const struct rtw_name *names, int nn, int what,
		    const u16 *freqs,
		    int n); /* beside "any network" also these, which may be hidden */
int wlan_scan_on(struct wlan *w, const u8 *ssid, u8 ssid_len, int what, const u16 *freqs,
		 int n); /* only these channels (MHz); n == 0: all */
void wlan_scan_stop(struct wlan *w);
int wlan_networks(struct wlan *w, void (*f)(void *arg, const struct wlan_net *n),
		  void *arg); /* f must not call wlan_* */
int wlan_connect(struct wlan *w,
		 const struct wlan_join *j); /* the network must be in the list of the last scan */
void wlan_leave(struct wlan *w);
int wlan_send(struct wlan *w, struct sk_buff *skb); /* an ethernet frame; always consumes it */

/* keep.c: a wanted connection */
struct keep_ops {
	void *arg;
	void (*link)(void *arg, bool up);
	void (*rx)(void *arg, struct sk_buff *skb);
	void (*room)(void *arg);
	void (*scanned)(void *arg, bool aborted);
	void (*state)(void *arg, enum wlan_state s, enum wlan_why why, u16 code);
	void (*anew)(void *arg, int error);
	int (*signal)(void *arg);
}; /* link, scanned, state, anew: with the wiphy lock; anew: the card was started again after an
      error */

struct keep {
	struct wlan *w;
	struct keep_ops ops;
	struct wlan_join j;
	bool on, want, up, was_up, fresh, once;
	int tries, keyfails, restarts, failed, error;
	enum wlan_why why;
	u16 code;
	u64 since, scanned;
	long rx_frames, rx_bytes;
	struct wiphy_delayed_work step;
	bool mend, mend_scan;
	u16 mend_freq[2]; /* where the access point may be; [1]: where it was, when it said that it
			     moves (anybody can say that in its name) */
	int mend_quick, mended;
	u64 mend_t, mend_until, mend_last;

	struct wlan_try_end {
		enum wlan_why why;
		u16 code;
	} mend_for; /* a short break is mended before anybody above hears of it */
	struct wiphy_delayed_work look;
	bool roam, roam_scan, back, forced;
	u8 from[6];
	u16 from_f, ch[8];
	int nch, lows, roam_sig, roam_n, roams;
	unsigned roam_wait;
	u64 roam_next; /* another access point of the same network; keep.c */
};

int keep_up(struct keep *k, struct wlan *w, const struct keep_ops *ops); /* the card on */
void keep_down(struct keep *k); /* off; the key is wiped */
int keep_join(struct keep *k,
	      const struct wlan_join *j); /* at once 0; then link(), or keep.why says why not */
int keep_try(struct keep *k,
	     const struct wlan_join *j); /* one attempt, and nothing by itself after the end of the
					    connection: state() tells everything */
void wlan_ps(
	struct wlan *w,
	bool on); /* sleep between the beacons while connected, now and in every later connection */
void keep_scan_free(struct keep *k); /* somebody else wants to search: our own search ends */
extern int keep_roaming; /* 1 by itself; 0 never; 2 now, to whatever other access point of the
			    network is there (a test; then 1 again) */
void keep_leave(struct keep *k); /* the key is wiped */

/* between the files */
void scan_note(struct wlan *w, const struct wheard *h);
void multi_bssid(struct wlan *w, const struct wheard *h);
int rnr_collect(struct wlan *w, const struct cfg80211_ssid *ssids, int nssids, struct wsix *o,
		int most);
int wlan_akm(const struct rsn_info *r, const struct wlan_join *j, int band, bool *mfp);
int auth_begin(struct wlan *w, bool h2e);
void auth_send(struct wlan *w);
unsigned auth_ms(struct wlan *w);
void auth_down(struct wlan *w);
void auth_forget_all(struct wlan *w);
void auth_bad_key(struct wlan *w);
enum auth_result auth_got(struct wlan *w, u16 alg, u16 seq, u16 st, const u8 *p, unsigned n,
			  enum wlan_why *why, u16 *code);
void bip_mic(const u8 key[16], const u8 *f, size_t n, u8 mic[8]);
enum mfp_verdict mfp_check(struct wlan *w, struct sk_buff *s, const struct ieee80211_rx_status *st);
void mfp_forged(struct wlan *w, u16 reason);
void mfp_action(struct wlan *w, const u8 *p, unsigned n);
void mfp_down(struct wlan *w);
void mfp_init(struct wlan *w);
int scan_start(struct wlan *w, const u8 *ssid, u8 ssid_len, int what);
void scan_end(struct wlan *w);
void scan_flush(struct wlan *w);
int scan_names(struct wlan *w, const struct rtw_name *names, int nn, int what, const u16 *freqs,
	       int nf);
int scan_go(struct wlan *w, const u8 *ssid, u8 n, int what, const u16 *freqs, int nf);
u16 scan_heard_on(struct wlan *w, const u8 *bssid, u64 since); /* MHz; 0: not since then */
void sta_beacon(struct wlan *w, const u8 *ie, size_t n);
void sta_csa(struct wlan *w, struct ieee80211_channel *now, const u8 *ie, size_t n);
void scan_beacon(struct wlan *w, struct sk_buff *skb, const struct ieee80211_rx_status *st);
struct wbss *scan_find(struct wlan *w,
		       const struct wlan_join *j); /* a copy, or 0: kfree(->ies), kfree() */
size_t caps_rates(struct ieee80211_supported_band *sb, u8 *p);
size_t caps_ht(struct ieee80211_supported_band *sb, u8 *p);
size_t caps_vht(struct ieee80211_supported_band *sb, u8 *p);
size_t caps_he(struct ieee80211_supported_band *sb, u8 *p, int width);
bool caps_he_ok(const struct wlan_elems *e, struct ieee80211_supported_band *sb);
extern int wlan_no_mfp; /* 1: no protected management frames, and so no WPA3 */
extern int wlan_no_he; /* 1: as if we could do ac only */
size_t caps_ext(struct ieee80211_supported_band *sb, u8 *p, bool he);
#define CAPS_MAX 256
void caps_chandef(struct wlan *w, const struct wlan_elems *e, struct ieee80211_channel *ch,
		  struct cfg80211_chan_def *d);
void caps_peer(struct wlan *w, const struct wlan_elems *e, struct ieee80211_supported_band *sb,
	       const struct cfg80211_chan_def *d, struct ieee80211_link_sta *ls);
u32 caps_peer_rates(const struct wlan_elems *e, struct ieee80211_supported_band *sb, u32 *basic);
struct ieee80211_mgmt *sta_frame(struct wlan *w, struct sk_buff **s, u16 type, unsigned more);
void sta_work_init(struct wlan *w);
void sta_stop(struct wlan *w, enum wlan_why why, u16 code, bool say);
void sta_lost(struct wlan *w, enum wlan_why why);
void scan_init(struct wlan *w);
void scan_failed(struct wlan *w, const u8 *bssid);
void reg_country(struct wlan *w, const u8 *a2);
void reg_now(struct wlan *w);
void wmm_set(struct wlan *w, const struct wlan_elems *e);
void rx_frame(struct wlan *w, struct sk_buff *skb);
bool ba_order(struct wlan *w, struct sk_buff *skb, int tid, u16 sn);
void ba_bar(struct wlan *w, const u8 *p, unsigned n);
void ba_stranger(struct wlan *w, int tid);
void ba_action(struct wlan *w, const u8 *p, unsigned n);
void ba_down(struct wlan *w);
void ba_init(struct wlan *w);
struct wtxq *txq_new(struct wlan *w, struct ieee80211_sta *sta, u8 tid);
void txq_free(struct wlan *w, struct ieee80211_txq *t);
void tx_mgmt(struct wlan *w, struct sk_buff *skb);
int tx_ether(struct wlan *w, struct sk_buff *skb, u32 mark);
void tx_wake(struct wlan *w);
struct sk_buff *tx_new(struct wlan *w, unsigned n);
#endif
