// SPDX-License-Identifier: GPL-2.0-only
/* The side of the native driver that talks to macOS's Wi-Fi family: answers its requests, sends its
 * messages. Always inside the gate of the family's work queue. */
#include <shim.h>
#include "wcl.h"
#include "../wlan/wlan.h"
#include "../wlan/crypto.h"
const struct wreq wcl_requests[] = {
#include "requests.inc"
};
const int wcl_nrequests = ARRAY_SIZE(wcl_requests);

static const struct wreq *find(int cmd, int set)
{
	for (int i = 0; i < wcl_nrequests; i++)
		if (wcl_requests[i].cmd == cmd && (set < 0 || wcl_requests[i].set == set))
			return &wcl_requests[i];
	return NULL;
}

const char *wcl_name(int cmd)
{
	const struct wreq *r = find(cmd, -1);
	return r ? r->name : "not for the driver";
}

void wcl_ask(struct nat *n, int cmd)
{
	if (cmd < 0 || cmd >= WQ_MOST) {
		n->unknown++;
		return;
	}
	if (!n->asked[cmd]++ && !n->quiet)
		printk_("", "macOS asks for the first time: %d %s", cmd, wcl_name(cmd));
}

static unsigned refuse(struct nat *n, int cmd, int set)
{
	if (!n->refused[cmd]++ && !n->quiet)
		printk_("", "  %s %s (%d): not supported", set ? "set" : "get", wcl_name(cmd), cmd);
	return NUNSUPP;
}

int wcl_summary(struct nat *n, char *to, int size)
{
	int k = 0;
	for (int i = 0; i < WQ_MOST && k < size - 80; i++)
		if (n->asked[i] || n->refused[i])
			k += scnprintf(to + k, size - k, "%4d %-36s asked %u, not supported %u\n",
				       i, wcl_name(i), n->asked[i], n->refused[i]);
	for (int i = 0; i < 256 && k < size - 80; i++)
		if (n->posted[i])
			k += scnprintf(to + k, size - k, "message %d sent %u times\n", i,
				       n->posted[i]);
	k += scnprintf(to + k, size - k,
		       "messages refused by macOS %u, requests with an unknown number %u, requests "
		       "with wrong contents %u, notes lost %u\n",
		       n->post_failed, n->unknown, n->bad_len, n->elost);
	return k;
}

int wcl_post(struct nat *n, nu32 msg, const void *d, nu32 len)
{
	int r;
	if (!!d != !!len || (msg == WM_RESET && (len != 4 || *(const nu32 *)d > 1)) ||
	    (msg == WM_DEAUTH && len != sizeof(struct wm_deauth))) {
		WARN_ON(1);
		return NBADARG;
	} /* these would be panics */
	r = n->os.post(n->os.arg, msg, d, len);
	if (msg < 256)
		n->posted[msg]++;
	if (r && !n->post_failed++)
		printk_("", "macOS refused message %u: %#x", msg, r);
	return r;
}

/* ---- networks ---- */
static nu16 spec(int freq)
{
	int c = ieee80211_freq_khz_to_channel(freq * 1000);
	return c | 0x1000 | (freq < 3000 ? 0 : freq < 5925 ? 0xc000 : 0x4000);
}

static bool sae(const nu8 *a)
{
	return !a[0] && a[1] == 0x0f && a[2] == 0xac &&
	       (a[3] == 8 || a[3] == 9 || a[3] == 24 || a[3] == 25);
}

static bool psk(const nu8 *a)
{
	return !a[0] && a[1] == 0x0f && a[2] == 0xac && (a[3] == 2 || a[3] == 6);
}

static nu32 le16(const nu8 *p)
{
	return p[0] | p[1] << 8;
}

nu32 wcl_filter_ies(nu8 *p, nu32 n)
{
	bool changed = false;
	nu32 i, z;
	for (i = 0; i + 2 <= n && i + 2 + p[i + 1] <= n; i += 2 + p[i + 1]) {
		nu8 *e = p + i + 2;
		nu32 l = p[i + 1], o, k, c, w = 0;
		bool has_psk = false, has_sae = false;
		if (p[i] != 48 || l < 8 || le16(e) != 1)
			continue;
		o = 6 + 2;
		c = le16(e + 6);
		if (c > 16 || o + 4 * c + 2 > l)
			continue;
		o += 4 * c;
		c = le16(e + o);
		if (!c || c > 16 || o + 2 + 4 * c > l)
			continue;
		for (k = 0; k < c; k++) {
			has_psk |= psk(e + o + 2 + 4 * k);
			has_sae |= sae(e + o + 2 + 4 * k);
		}
		z = o + 2 + 4 * c;
		if (!has_psk || !has_sae || (l >= z + 2 && e[z] & RSN_MFPR))
			continue;
		for (k = 0; k < c; k++)
			if (!sae(e + o + 2 + 4 * k)) {
				memmove(e + o + 2 + 4 * w, e + o + 2 + 4 * k, 4);
				w++;
			}
		e[o] = w;
		e[o + 1] = 0;
		memmove(e + o + 2 + 4 * w, e + z, n - (i + 2 + z));
		p[i + 1] = l - 4 * (c - w);
		n -= 4 * (c - w);
		changed = true;
	}
	n = i;
	for (i = 0; changed && i + 2 <= n;) {
		z = 2 + p[i + 1];
		if (p[i] == 244) {
			memmove(p + i, p + i + z, n - i - z);
			n -= z;
		} else
			i += z;
	} /* what stands behind a damaged end is left out */
	return n;
}

void wcl_bss_msg(struct wm_bss *m,
		 const struct rtw_bss *b) /* room for NAT_BSS_MAX; ies_len is at most WM_IES_MAX */
{
	memset(m, 0, sizeof(*m));
	m->spec = spec(b->freq);
	m->chan = m->spec & 0xff;
	m->ssid_len = min_t(nu32, b->ssid_len, 32);
	memcpy(m->ssid, b->ssid, m->ssid_len);
	memcpy(m->bssid, b->bssid, 6);
	m->rssi = b->signal;
	m->noise = -95;
	m->interval = b->interval;
	m->cap = b->cap;
	m->flags = WBF_ALWAYS | WBF_RSSI | (m->ssid_len ? WBF_SSID : 0);
	memcpy(m + 1, b->ies, b->ies_len);
	m->ies = nat_can & CAN_WPA3 ? b->ies_len : wcl_filter_ies((nu8 *)(m + 1), b->ies_len);
}

/* ---- the connection, as WCL wants to hear of it ---- */
static void connection_gone(struct nat *n)
{
	n->joining = n->linked = n->assoc = n->keyed = n->bss_given = 0;
	if (n->joined) {
		n->joined = 0;
		n->os.link(n->os.arg, 0, 0);
	}
	memset(&n->st, 0, sizeof(n->st));
}

static void link_msg(struct nat *n, int up)
{
	struct wm_link l = {.up = up, .reason = 255};
	memcpy(l.bssid, n->try_.bssid, 6);
	if (up)
		l.rssi = n->bss_len ? ((struct wm_bss *)n->bss)->rssi : 0;
	n->linked = up;
	wcl_post(n, WM_LINK, &l, sizeof(l));
}

/* with every fetch of the description (5 s), sooner when the signal changed much. Only what is
 * true: beacons that came, or, when the firmware keeps them for itself, one if the network was
 * heard from in the last 5 s. Else WCL shall leave, as with a real card */
void wcl_quality(struct nat *n)
{
	struct wm_lqm q = {};
	nu64 now = n->os.ms(n->os.arg);
	int s = n->st.signal;
	long b = n->st.beacons - n->told;
	if (!n->joined || s >= 0 || s < -127 ||
	    (now - n->t_lqm < 6500 && abs(s - n->told_rssi) < 5))
		return;
	if (b <= 0)
		b = n->st.quiet_ms < 5000;
	n->told = n->st.beacons;
	n->t_lqm = now;
	n->told_rssi = s;
	q.rssi_ok = q.snr_ok = q.noise_ok = 1;
	q.rssi = s;
	q.noise = -95;
	q.snr = s + 95;
	q.beacons = b;
	q.beacons_ok = q.is_new = q.counted = b > 0;
	wcl_post(n, WM_LQM, &q, sizeof(q));
}

static void connected_msg(struct nat *n, int status, int reason, int st)
{
	struct wm_connected c = {.status = status, .reason = reason};
	memcpy(c.p[0].bssid, n->try_.bssid, 6);
	c.p[0].st = st;
	wcl_post(n, WM_CONNECTED, &c, sizeof(c));
}

static void assoc_msg(struct nat *n, int status)
{
	struct wm_assoc a = {.status = status, .st = status ? NERR : 0};
	memcpy(a.bssid, n->try_.bssid, 6);
	wcl_post(n, WM_ASSOC, &a, sizeof(a));
}

static void deauth_msg(struct nat *n, int reason)
{
	struct wm_deauth d = {.reason = reason, .deauth = 1};
	memcpy(d.bssid, n->try_.bssid, 6);
	wcl_post(n, WM_DEAUTH, &d, sizeof(d));
}

static void join_failed(struct nat *n, int status, int reason, unsigned st)
{
	int l = n->linked;
	if (!n->joining)
		return;
	if (!n->assoc)
		assoc_msg(n, status ?: 1);
	connected_msg(n, status ?: 1, reason, st);
	if (l)
		link_msg(n, 0);
	connection_gone(n);
}

static void advance(struct nat *n) /* "connected" only after WCL has fetched the network's
				      description: without it, it would panic */
{
	struct wm_beacon b = {};
	if (!n->joining || !n->keyed || !n->bss_given)
		return;
	memcpy(b.p.bssid, n->try_.bssid, 6);
	wcl_post(n, WM_BEACON, &b, sizeof(b));
	connected_msg(n, 0, 0, 0);
	n->joining = 0;
	n->joined = 1;
	n->os.link(n->os.arg, 1, n->st.tx_rate / 10);
	n->t_lqm = 0;
	n->told = 0;
	wcl_quality(n);
}

void wcl_state(struct nat *n, const struct nat_ev *e, const nu8 *bss, nu32 len)
{
	int s = e->a, why = e->b, code = e->c;
	if (!n->joining && !n->joined)
		return;
	if (s >= WLAN_KEYS) {
		if (n->joined)
			return;
		if (!n->assoc) {
			if (!len) {
				join_failed(n, 1, 0, NERR);
				n->leave = 1;
				n->seq++;
				return;
			}
			memcpy(n->bss, bss, len);
			n->bss_len = len;
			n->assoc = 1;
			assoc_msg(n, 0);
			n->bss_given = 0;
			n->t_link = n->os.ms(n->os.arg);
			link_msg(n, 1);
		}
		if (s == WLAN_RUN)
			n->keyed = 1;
		advance(n);
		return;
	}
	if (s != WLAN_IDLE || why == WHY_ASKED || why == WHY_NONE)
		return;
	if (n->joining) {
		if (why == WHY_KEYS || why == WHY_SENT_AWAY)
			deauth_msg(n, code ?: 15);
		join_failed(n, why == WHY_AUTH_REFUSED || why == WHY_ASSOC_REFUSED ? code : 1,
			    why == WHY_KEYS ? 15 : code, why == WHY_NO_ANSWER ? NTIMEOUT : NERR);
	} else {
		if (why == WHY_SENT_AWAY || why == WHY_KEYS)
			deauth_msg(n, code ?: 1);
		link_msg(n, 0);
		connection_gone(n);
	}
	n->bss_len = 0;
}

/* our connection is at another access point of the same network now. "The link is up" while it is
 * up: WCL fetches the new description (BSS_INFO), makes it the current one and tells everybody. If
 * it asked for something else meanwhile, that counts */
void wcl_moved(struct nat *n, const nu8 *bss, nu32 len, const struct rtw_status *t)
{
	if (!n->joined || n->leave || n->join || !memcmp(t->bssid, n->try_.bssid, 6) ||
	    t->ssid_len != n->try_.ssid_len || memcmp(t->ssid, n->try_.ssid, t->ssid_len))
		return;
	memcpy(n->bss, bss, len);
	n->bss_len = len;
	memcpy(n->try_.bssid, t->bssid, 6);
	n->st = *t;
	n->t_lqm = 0;
	n->told = 0;
	link_msg(n, 1);
	if (n->joined) {
		n->os.link(n->os.arg, 1, n->st.tx_rate / 10);
		wcl_quality(n);
	}
}

void wcl_tick(struct nat *n)
{
	if (n->joining && n->linked && !n->bss_given && n->os.ms(n->os.arg) - n->t_link > 3000) {
		printk_("", "macOS did not ask for the network's description");
		join_failed(n, 1, 0, NTIMEOUT);
		n->leave = 1;
		n->seq++;
	}
}

static void forget(struct nat *n)
{
	crypto_wipe(n->try_.key, 32);
	crypto_wipe(n->try_.pw, 64);
	n->try_.pw_len = 0;
	n->join = 0;
	n->seq++;
}

static void leave(struct nat *n)
{
	forget(n);
	connection_gone(n);
	n->bss_len = 0;
	n->leave = 1;
	n->os.wake(n->os.arg);
}

/* ---- on and off ---- */
static void available(struct nat *n, int yes)
{
	struct wm_available a = {
		.version = 3, .available = yes, .reason = yes ? 0xe0821803 : 0xe0821804};
	wcl_post(n, WM_AVAILABLE, &a, sizeof(a));
}

static void reset_msg(struct nat *n, nu32 done)
{
	wcl_post(n, WM_RESET, &done, 4);
}

void wcl_scan_end(struct nat *n, nu32 status)
{
	if (!n->scanning)
		return;
	n->scanning = 0;
	wcl_post(n, WM_SCANDONE, &status, 4);
}

void wcl_powered(struct nat *n, int ok)
{
	if (ok) {
		n->on = 1;
		n->failed = 0;
		reset_msg(n, 1);
		available(n, 1);
	} else {
		n->on = 0;
		n->failed = 1;
		n->want = n->said = 0;
		wcl_post(n, 1, NULL, 0);
	}
} /* 1: "the power has changed", so that the menu shows the truth */

void wcl_off(struct nat *n)
{
	wcl_scan_end(n, NABORTED);
	if (n->joining)
		join_failed(n, 1, 0, NOFFLINE);
	else if (n->joined) {
		link_msg(n, 0);
		connection_gone(n);
	}
	forget(n);
	n->leave = 0;
	memset(&n->sc, 0, sizeof(n->sc));
	if (n->on)
		available(n, 0);
	n->on = 0;
}

void wcl_anew(struct nat *n, int error)
{
	if (error) {
		wcl_off(n);
		wcl_powered(n, 0);
		return;
	}
	wcl_scan_end(n, NABORTED);
	available(n, 0);
	reset_msg(n, 0);
	reset_msg(n, 1);
	available(n, 1);
} /* "not available" first: only the change back makes WCL wake its scan and join managers, which
     the reset has halted */

/* ---- what macOS wants ---- */
/* once each; what does not fit is still found if it is not hidden */
static void want_name(struct nat *n, const nu8 *s, nu32 len)
{
	if (!len || len > 32 || n->sc.nn >= RTW_NAMES)
		return;
	for (int i = 0; i < n->sc.nn; i++)
		if (n->sc.names[i].len == len && !memcmp(n->sc.names[i].ssid, s, len))
			return;
	n->sc.names[n->sc.nn].len = len;
	memcpy(n->sc.names[n->sc.nn++].ssid, s, len);
}

static unsigned scan(struct nat *n, const struct wq_scan *q)
{
	if (q->count > 400 || q->ssid_len > 32 || q->type < 1 || q->type > 4) {
		n->bad_len++;
		return NBADARG;
	}
	if (n->level < LV_SCAN || !n->on)
		return NNOTREADY;
	if (n->scanning || n->joining)
		return NBUSY;
	memset(&n->sc, 0, sizeof(n->sc));
	n->sc.quiet = q->type == 2;
	if (!n->sc.quiet) {
		want_name(n, q->ssid, q->ssid_len);
		for (nu32 i = 0; i < q->nnames && i < 10; i++)
			want_name(n, q->n[i].ssid, q->n[i].len);
	}
	for (nu32 i = 0; i < q->count && n->sc.nf < 128; i++) {
		nu32 c = q->c[i].chan, f = q->c[i].flags;
		if (!c || c > 233)
			continue;
		f = f & 0x2000           ? 5950 + 5 * c
		    : f & 0x10 || c > 14 ? 5000 + 5 * c
		    : c == 14            ? 2484
					 : 2407 + 5 * c;
		for (int k = 0; k < n->nch; k++)
			if (n->ch[k].freq == f) {
				n->sc.f[n->sc.nf++] = f;
				break;
			}
	}
	if (n->told_scans < 8 && !n->quiet) {
		int b[3] = {0};
		n->told_scans++;
		for (int i = 0; i < n->sc.nf; i++)
			b[n->sc.f[i] < 3000 ? 0 : n->sc.f[i] < 5925 ? 1 : 2]++;
		printk_("",
			"a search: %u channels wanted; of ours %d, %d and %d on 2.4, 5 and 6 GHz, %d names%s",
			q->count, b[0], b[1], b[2], n->sc.nn, n->sc.quiet ? ", only listening" : "");
	}
	if (q->count && !n->sc.nf)
		return NUNSUPP;
	n->scanning = 1;
	n->sc.start = 1;
	n->os.wake(n->os.arg);
	return NOK;
}

static unsigned join(struct nat *n, const struct wq_join *q)
{
	const nu8 *b = q->c[0].bssid;
	bool open;
	if (q->count < 1 || q->count > 10 || !q->ssid_len || q->ssid_len > 32 || q->key.len > 64 ||
	    (q->pmk_len && q->pmk_len > 32 && q->key.cipher == WKEY_PWD) || !wcl_mac_ok(b)) {
		n->bad_len++;
		return NBADARG;
	}
	if (n->level < LV_JOIN || !n->on)
		return NNOTREADY;
	bool psk = q->upper & WAUTH_PSK, sae = q->upper & WAUTH_SAE && nat_can & CAN_WPA3,
	     ext = sae && q->allow & WALLOW_EXT,
	     pmk = q->key.len == 32 && (q->key.cipher == WKEY_PMK || q->key.cipher == WKEY_PMKSA),
	     pwd = q->key.len && q->key.cipher == WKEY_PWD;
	if (ext) {
		psk = psk || q->allow & WALLOW_PSK;
		sae = q->allow & (WALLOW_SAE | WALLOW_PSK);
	}
	open = !q->upper && !q->key.len;
	if (q->lower != 1 || (!open && !(pwd && sae) &&
			      !(psk && (pmk || (pwd && (q->pmk_len == 32 ||
							(q->key.len >= 8 && q->key.len < 64))))))) {
		printk_("",
			"a network with a protection that this driver does not know yet (%u, %#x, "
			"key %u of %u bytes)",
			q->lower, q->upper, q->key.cipher, q->key.len);
		return NUNSUPP;
	}
	if (n->joining || n->joined) {
		connection_gone(n);
		n->leave = 1;
	}
	n->bss_len = 0;
	memset(&n->try_, 0, sizeof(n->try_));
	n->try_.ssid_len = q->ssid_len;
	memcpy(n->try_.ssid, q->ssid, q->ssid_len);
	memcpy(n->try_.bssid, b, 6);
	n->try_.has_key = pmk || (pwd && q->pmk_len == 32);
	if (n->try_.has_key)
		memcpy(n->try_.key, pmk ? q->key.key : q->pmk, 32);
	if (pwd) {
		n->try_.pw_len = q->key.len;
		memcpy(n->try_.pw, q->key.key, q->key.len);
	}
	n->try_.sae = !sae || !pwd ? 0 : psk ? 1 : 2;
	if (!open && !n->quiet)
		printk_("", "macOS wants to join with %#x (%#x, may take %#x), a %s%s", q->upper,
			q->upper_ext, q->allow, pwd ? "password" : "key",
			pwd && q->pmk_len ? " and a key" : "");
	n->seq++;
	n->join = n->joining = 1;
	n->os.wake(n->os.arg);
	return NOK;
}

static unsigned power(struct nat *n, const nu32 *d)
{
	nu32 s = d[2];
	if (!d[1] || s > 3) {
		n->bad_len++;
		return NBADARG;
	}
	if (s && n->level < LV_SCAN)
		return NNOTREADY;
	if (s)
		n->failed = 0;
	else if (n->on) {
		forget(n);
		if (n->joined) {
			n->joined = 0;
			n->os.link(n->os.arg, 0, 0);
		}
	}
	if (s && n->nap)
		n->hint = 1; /* airportd does this when the user is back ("USER WAKE, applying user
				power pref") */
	n->said = s;
	n->want = s;
	n->os.wake(n->os.arg);
	return NOK;
}

static void country(struct nat *n, nu8 *to)
{
	const char *c = n->air_country[0] && n->air_country[0] != '0' ? n->air_country
			: n->country[0]                               ? n->country
								      : "XX";
	to[0] = c[0];
	to[1] = c[1];
}

static unsigned channel(struct nat *n, nu32 *d)
{
	nu32 f;
	if (!n->joined || !n->st.freq)
		return NNOTREADY;
	d[1] = 1;
	d[2] = spec(n->st.freq) & 0xff;
	f = 0x80 | (n->st.freq < 3000 ? 8 : n->st.freq < 5925 ? 0x10 : 0x2000);
	f |= n->st.width == 160 ? 0x800 : n->st.width == 80 ? 0x400 : n->st.width == 40 ? 4 : 2;
	d[3] = f;
	return NOK;
}

static unsigned channels(struct nat *n, int cmd, void *data)
{
	struct wq_channels *a = data;
	struct wq_channels2 *b = data;
	nu32 *d = data;
	if (!n->nch)
		return NNOTREADY;
	if (cmd == WQ_CHANNELS)
		country(n, a->country);
	else if (cmd == WQ_CHANNELS_INFO)
		country(n, b->country);
	bool six, any = false;
	for (int i = 0; i < n->nch; i++) {
		const struct rtw_chan *c = &n->ch[i];
		nu16 s = spec(c->freq);
		bool two = c->freq < 3000;
		six = c->freq > 5925;
		any |= six;
		if (cmd == WQ_CHANNELS) {
			a->c[a->count].spec = s;
			a->c[a->count].chan = c->number;
			a->c[a->count++].flags = !!c->indoor | !!c->radar << 1 | !!c->passive << 2;
		} else if (cmd == WQ_CHANNELS_INFO) {
			int k = b->count++;
			b->spec[k] = b->fwspec[k] = s;
			b->chan[k] = c->number;
			b->indoor[k] = c->indoor;
			b->dfs[k] = c->radar;
			b->passive[k] = c->passive;
			b->w40[k] = 1;
			b->w80[k] = !two;
			b->bits[k] = 3 | (two ? 0 : 4) | (c->radar ? 8 : 0) | (c->passive ? 32 : 0);
		} else {
			nu32 *e = d + 2 + 3 * d[1]++;
			e[0] = 1;
			e[1] = c->number;
			e[2] = 2 |
			       (two   ? 8
				: six ? 0x2000
				      : 0x10) |
			       (c->passive ? 0 : 0x80) | (c->radar ? 0x100 : 0);
		}
	}
	if (any && cmd == WQ_CHANNELS)
		a->six = 1;
	return NOK; /* "6 GHz in this country"
		       (WCLDeviceConfiguration::is6ESupportedInCurrentCountry) */
}

static unsigned more(struct nat *n, nu8 *d) /* rates and MCS, shown in the details of the network */
{
	struct wlan_elems e;
	nu32 k = 0, *w = (nu32 *)d;
	if (!n->bss_len)
		return NNOTREADY;
	wlan_elems(n->bss + sizeof(struct wm_bss), ((struct wm_bss *)n->bss)->ies, &e);
	for (int j = 0; j < 2; j++) {
		const struct wel *r = j ? &e.xrates : &e.rates;
		for (int i = 0; r->d && i < r->n && k < 15; i++, k++) {
			w[2 + 3 * k] = 1;
			w[3 + 3 * k] = (r->d[i] & 0x7f) / 2;
		}
	}
	w[0] = 1;
	put_unaligned_le16(k, d + 4);
	put_unaligned_le32(1, d + 0xbc);
	if (e.ht_cap.d && e.ht_cap.n >= 19)
		memcpy(d + 0xc0, e.ht_cap.d + 3, 10);
	put_unaligned_le32(1, d + 0xcc);
	put_unaligned_le16(e.vht_cap.d && e.vht_cap.n >= 12 ? get_unaligned_le16(e.vht_cap.d + 8)
							    : 0xffff,
			   d + 0xd0);
	put_unaligned_le32(1, d + 0xd4);
	put_unaligned_le16(e.he_cap.d ? 0xfffa : 0xffff, d + 0xd8);
	return NOK;
}

static unsigned version(nu8 *d, const char *s)
{
	nu32 k = strlen(s);
	*(nu32 *)d = 1;
	put_unaligned_le16(k, d + 4);
	memcpy(d + 6, s, k);
	return NOK;
}

int wcl_mac_ok(const nu8 *a)
{
	nu8 x = 0;
	for (int i = 0; i < 6; i++)
		x |= a[i];
	return x && !(a[0] & 1);
}

unsigned wcl_set_mac(struct nat *n, const nu8 *a)
{
	return !a || !wcl_mac_ok(a) ? NBADARG : memcmp(a, n->mac, 6) ? NNOTPERM : NOK;
} /* "not permitted": WCL goes on with the card's own address */

#define GET(c) ((c) * 2)
#define SET(c) ((c) * 2 + 1)

unsigned wcl_request(struct nat *n, int cmd, int set, void *data)
{
	const struct wreq *q;
	nu32 *d = data;
	if (cmd < 0 || cmd >= WQ_MOST) {
		n->unknown++;
		return NUNSUPP;
	}
	q = find(cmd, set);
	if (!q)
		return refuse(n, cmd, set);
	if (!data && q->len) {
		n->bad_len++;
		return NBADARG;
	}
	if (!set && q->len)
		switch (cmd) {
		case WQ_CHANNEL:
		case WQ_POWERSAVE:
		case WQ_TXPOWER:
		case WQ_RATE:
		case WQ_CARD_CAPS:
		case WQ_OP_MODE:
		case WQ_RSSI:
		case WQ_POWER:
		case WQ_SUP_CHANNELS:
		case WQ_DRIVER_VERSION:
		case WQ_HARDWARE_VERSION:
		case WQ_COUNTRY:
		case WQ_GUARD:
		case WQ_MCS:
		case WQ_MCS_VHT:
		case WQ_CHANNELS_INFO:
		case WQ_HW_SUP_CHANNELS:
		case WQ_NSS:
		case WQ_HW_ADDR:
		case WQ_LOW_LATENCY:
		case WQ_BSS_INFO:
		case WQ_TRAFFIC:
		case WQ_CHANNELS:
		case WQ_BSS_MORE:
		case WQ_HT_CAPS:
		case WQ_VHT_CAPS:
		case WQ_HE_CAPS:
			memset(data, 0, q->len);
			d[0] = 1;
		}
	switch (cmd * 2 + !!set) {
	case GET(WQ_CHANNEL):
		return channel(n, d);
	case GET(WQ_POWERSAVE):
		d[1] = n->mac_ps;
		return NOK; /* what macOS set. We go by debug.rtw89n_ps */
	case SET(WQ_POWERSAVE):
		if (d[1] != n->mac_ps)
			printk_("", "macOS sets power saving to %u", d[1]);
		if (d[1] > 1)
			return NUNSUPP;
		n->mac_ps = d[1];
		return NOK; /* 0 and 1 are what Apple's own driver takes */
	case GET(WQ_TXPOWER):
		d[1] = 0;
		d[2] = 20;
		return n->joined ? NOK : NNOTREADY;
	case GET(WQ_RATE):
		d[1] = 1;
		d[2] = n->st.tx_rate / 10;
		return n->joined && d[2]
			       ? NOK
			       : NNOTREADY; /* the card reports it after the first packets */
	case GET(WQ_CARD_CAPS): {
		nu8 *c = data;
		c[4] = 0x08;
		c[5] = 0x46;
		c[6] = 0x0e;
		c[7] = 0x20;
		c[9] = 0x40;
		c[13] = 0x02;
		c[21] = 0x80;
		if (nat_can & CAN_WPA3) {
			c[10] = 0x10;
			c[13] |= 0x08;
			c[16] = 0x08;
		}
		if (!n->caps.has_he && n->on)
			c[21] = 0;
		if ((nat_can & 7) == 7)
			c[15] = 0x40;
		return NOK;
	} /* AES-CCM; short slots and preambles, WPA2; WME, short guard intervals; two bands; tells
	     the end of a scan; ax. WPA3: SAE and hash to element, 6 GHz, and protected
	     management frames (byte 10 bit 4), without which Apple80211Associate refuses every WPA3
	     network with -3900 before the driver is asked. Byte 13 bit 1: a search takes a list of
	     names, without which Apple80211Scan refuses it with -3903. The bits that
	     AppleBCMWLANCore::getCARD_CAPABILITIES sets for checkForWPA3SAESupport, isSaeH2eEnabled
	     and is6GSupported. No TKIP */
	case GET(WQ_HT_CAPS):
		if (!n->caps.has_ht)
			return NNOTREADY;
		memcpy((nu8 *)data + 4, n->caps.ht, 28);
		return NOK; /* the whole elements (AppleBCMWLANCore::getHT_CAPABILITY,
			       getVHT_CAPABILITY) */
	case GET(WQ_VHT_CAPS):
		if (!n->caps.has_vht)
			return NNOTREADY;
		memcpy((nu8 *)data + 4, n->caps.vht, 14);
		return NOK;
	case GET(WQ_HE_CAPS): {
		nu8 *c = data;
		if (!n->caps.has_he)
			return NNOTREADY;
		memcpy(c + 8, n->caps.he_mac, 6);
		memcpy(c + 14, n->caps.he_phy, 11);
		memcpy(c + 26, n->caps.he_mcs, 8);
		return NOK;
	} /* places after the numbers in AppleBCMWLANCore::getHE_CAPABILITY: MCS maps at 0x1a, PHY
	     widths at 0x0e */
	case GET(WQ_OP_MODE):
		d[1] = 1;
		return NOK; /* a station */
	case GET(WQ_RSSI):
		if (!n->joined)
			return NNOTREADY;
		d[1] = 1;
		d[3] = d[7] = d[8] = d[12] = n->st.signal;
		return NOK;
	case GET(WQ_POWER):
		d[1] = 1;
		d[2] = d[3] = d[4] = d[5] = n->said;
		return NOK;
	case SET(WQ_POWER):
		return power(n, d);
	case GET(WQ_SUP_CHANNELS):
	case GET(WQ_HW_SUP_CHANNELS):
	case GET(WQ_CHANNELS_INFO):
	case GET(WQ_CHANNELS):
		if (cmd == WQ_CHANNELS)
			*(nu8 *)data = 0;
		else if (cmd == WQ_CHANNELS_INFO)
			d[0] = 0;
		return channels(n, cmd, data);
	case GET(WQ_DRIVER_VERSION):
		return version(data, "rtw89 native 0.2 (Linux 7.0)");
	case GET(WQ_HARDWARE_VERSION):
		return version(data, "RTL8852CE");
	case GET(WQ_COUNTRY):
		country(n, (nu8 *)data + 4);
		return NOK;
	case SET(WQ_COUNTRY): {
		const nu8 *c = (nu8 *)data + 4;
		if (c[0] >= 'A' && c[0] <= 'Z' && c[1] >= 'A' && c[1] <= 'Z') {
			n->country[0] = c[0];
			n->country[1] = c[1];
		}
		return NOK;
	} /* only remembered: what may be sent is decided as in Linux */
	case GET(WQ_GUARD):
		d[1] = n->st.tx_gi ?: 800;
		return n->joined ? NOK : NNOTREADY;
	case GET(WQ_MCS):
		if (!n->joined || !n->st.tx_kind)
			return NNOTREADY;
		d[1] = n->st.tx_mcs;
		return NOK;
	case GET(WQ_MCS_VHT):
		if (!n->joined || n->st.tx_kind < 5)
			return NNOTREADY;
		d[1] = n->st.tx_mcs;
		d[2] = n->st.tx_nss;
		d[3] = n->st.width;
		d[4] = n->st.tx_gi;
		return NOK;
	case GET(WQ_NSS):
		((nu8 *)data)[4] = 2;
		return NOK;
	case GET(WQ_HW_ADDR):
		memcpy((nu8 *)data + 4, n->mac, 6);
		return NOK;
	case GET(WQ_LOW_LATENCY):
		d[0] = 0;
		return NOK;
	case GET(WQ_BSS_INFO):
		if (!n->bss_len || !(n->joining || n->joined))
			return NNOTREADY;
		memcpy(data, n->bss, n->bss_len);
		n->bss_given = 1;
		if (n->joined) {
			if (n->os.ms(n->os.arg) - n->t_lqm > 3000)
				n->t_lqm = 0;
			wcl_quality(n);
		} else
			advance(n);
		return NOK; /* a new description wipes the noise out: the quality after it */
	case GET(WQ_BSS_MORE):
		return more(n, data);
	case GET(WQ_TRAFFIC): {
		nu64 *t = data;
		t[0] = 0;
		t[2] = n->st.tx_sent;
		t[3] = n->st.rx_frames;
		t[6] = osal_ns();
		return NOK;
	}
	case SET(WQ_SCAN):
		return scan(n, data);
	case SET(WQ_SCAN_ABORT):
		if (n->scanning) {
			n->sc.start = 0;
			n->sc.stop = 1;
			wcl_scan_end(n, NABORTED);
			n->os.wake(n->os.arg);
		}
		return NOK;
	case SET(WQ_SCAN_TIMES):
	case SET(WQ_FAST_LANE):
		return NOK; /* nothing to do; an error would end the connection */
	case SET(WQ_JOIN):
		return join(n, data);
	case SET(WQ_JOIN_ABORT):
		leave(n);
		wcl_post(n, WM_ABORTED, NULL, 0);
		return NOK;
	case SET(WQ_LEAVE):
		leave(n);
		return NOK; /* never 0xe0821806: then WCL would wait in a state where the next
			       connection is a panic */
	}
	return refuse(n, cmd, set);
}
