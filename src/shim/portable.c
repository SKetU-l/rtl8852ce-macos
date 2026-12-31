// SPDX-License-Identifier: GPL-2.0-only
/* The first hardware step for the system below: Linux's probe and remove for the one card, with
 * what they found in the log. */
#include <shim.h>
#include "../rtw89/core.h"
#include "../rtw89/reg.h"
#include "../rtw89/pci.h"
#include "../rtw89/mac.h"
#include "../rtw89/ps.h"
#include "../wlan/wlan.h"
#include "../wlan/crypto.h"
#include "ifc.h"
extern struct pci_driver *shim_pci_driver_rtw89_8852ce_driver;
/* ---- when the card may use memory ---- */
struct pci_dev *shim_master_wait;
static bool left_on;
int portable_again; /* portable_again: only the tests set it */

static int power_state(struct pci_dev *p)
{
	u32 v = p->base ? osal_read32((u8 *)p->base + R_AX_IC_PWR_STATE) : ~0u;
	return v == ~0u ? -1 : (int)u32_get_bits(v, B_AX_WLMAC_PWR_STE_MASK);
}

void shim_forget_master(void)
{
	shim_master_wait = NULL;
}

/* before every 32-bit write while the driver has asked for bus mastering, but not got it yet: the
 * command "switch on". The driver gives it only when the card was off */
void shim_master_check(u32 v, volatile void *a)
{
	struct pci_dev *p = shim_master_wait;
	if ((u8 *)a - (u8 *)p->base == R_AX_SYS_PW_CTRL && v & B_AX_APFN_ONMAC) {
		shim_master_wait = NULL;
		osal_pci_master(p->dev.os, 1);
	}
}

/* before the memory of the rings is given back: the card must not write any more, whether it could
 * be switched off or not */
void shim_dma_off(struct pci_dev *p)
{
	u16 st = 0;
	shim_master_wait = NULL;
	osal_pci_master(p->dev.os, 0);
	for (int i = 0; i < 50; i++) {
		if (pcie_capability_read_word(p, PCI_EXP_DEVSTA, &st) || st == 0xffff ||
		    !(st & PCI_EXP_DEVSTA_TRPND))
			return;
		osal_sleep_us(1000);
	}
	printk_("", "the card still has transactions under way");
}

void shim_pci_state(struct pci_dev *p, bool end)
{
	static const char *const n[] = {"off", "on", "asleep", "in between"};
	int s = power_state(p);
	printk_("", "the card is %s %s", s < 0 ? "not answering" : n[s],
		end ? "at the end" : "at the beginning");
	if (end)
		left_on = s < 0 || s == MAC_AX_MAC_ON;
}
/* ---- the second hardware step, in parts, each started by hand: open, start, scan (any number),
 * close ---- */
static struct pci_dev card;
static struct wlan *cw;
static bool used, isopen, isup;
static volatile int scan_ok;
static struct completion scan_end_c;
static struct keep keep;

static void ev_scan(void *a, bool aborted)
{
	scan_ok = aborted ? -1 : 1;
	if (portable_hooks)
		portable_hooks->scanned(aborted);
	else
		complete(&scan_end_c);
}

static void ev_link(void *a, bool up)
{
	printk_("", "link %s", up ? "up" : "down");
	net_link(up);
}

static void ev_rx(void *a, struct sk_buff *s)
{
	net_rx(s->data, s->len);
	kfree_skb(s);
}

static void ev_room(void *a)
{
	net_room();
}
const struct portable_hooks *portable_hooks; /* the native interface wants to know more */

static void ev_state(void *a, enum wlan_state s, enum wlan_why why, u16 code)
{
	if (portable_hooks)
		portable_hooks->state(s, why, code);
}

/* 0 the card is always awake; 1 it tells the access point that it sleeps between the beacons and
 * switches its receiver off; 2 it switches most of itself off besides, as Linux does */
static int ps_level = -1;

int portable_ps(int level)
{
	static struct rtw89_dev *of;
	static enum rtw89_ps_mode full;
	struct rtw89_dev *d;
	if (!isup)
		return -ENETDOWN;
	d = cw->hw.priv;
	wiphy_lock(cw->hw.wiphy);
	if (of != d) {
		of = d;
		full = d->ps_mode;
	}
	int was = ps_level;
	if (level != was) {
		rtw89_leave_lps(d);
		d->ps_mode = level == 2 ? full : RTW89_PS_MODE_NONE;
		ps_level = level;
	}
	wiphy_unlock(cw->hw.wiphy);
	if (level != was && (level || was > 0)) {
		wlan_ps(cw, level > 0);
		printk_("", "power saving: %s",
			level == 2 ? "on, with the card's own low power"
			: level    ? "on, only between the beacons"
				   : "off");
	}
	return 0;
}

static int ev_signal(void *a) /* dBm of our access point: the driver's running average over what it
				 received, else that of the last beacon */
{
	struct rtw89_sta_link *l =
		cw->sta ? rtw89_get_designated_link((struct rtw89_sta *)cw->sta->drv_priv) : NULL;
	int r = l ? ewma_rssi_read(&l->avg_rssi) : 0;
	if (r)
		return (r >> RSSI_FACTOR) - MAX_RSSI;
	struct wbss *x;
	spin_lock(&cw->l);
	list_for_each_entry (x, &cw->bss, l)
		if (ether_addr_equal(x->b.bssid, cw->bssid))
			r = x->b.signal / 100;
	spin_unlock(&cw->l);
	return r;
}

static void ev_anew(void *a, int error)
{
	if (portable_hooks)
		portable_hooks->anew(error);
}

static void look_irq(const char *what)
{
	struct rtw89_dev *d = cw->hw.priv;
	struct rtw89_pci *p = (struct rtw89_pci *)d->priv;
	printk_("",
		"%s: %ld interrupts, timer looked %ld times without one, %ld of them found "
		"something; %ld ring entries; receive ring at %u of %u",
		what, shim_irq.irqs, shim_irq.looks, shim_irq.found, shim_irq.work,
		p->rx.rings[0].bd_ring.wp, p->rx.rings[0].bd_ring.len);
}

static bool once(void)
{
	if (used && !portable_again) {
		printk_("", "only once in each start of macOS%s",
			left_on ? "; the card was left switched on" : "");
		return false;
	}
	used = true;
	left_on = false;
	return true;
}

static void identify(struct pci_dev *p, void *os)
{
	memset(p, 0, sizeof(*p));
	p->dev.os = os;
	p->vendor = osal_pci_cfg_read(os, 0, 2);
	p->device = osal_pci_cfg_read(os, 2, 2);
	p->subsystem_vendor = osal_pci_cfg_read(os, 0x2c, 2);
	p->subsystem_device = osal_pci_cfg_read(os, 0x2e, 2);
}

static int finish(struct pci_dev *p, int r)
{
	shim_devres_release(&p->dev);
	if (left_on)
		printk_("", "the card could not be switched off; it cannot reach memory any more. "
			    "Switching the computer off and on is the way to reset it");
	return r ? r : left_on ? -EIO : 0;
}

int portable_open(void *os)
{
	struct pci_driver *drv = shim_pci_driver_rtw89_8852ce_driver;
	int r;
	if (isopen || !once())
		return -EBUSY;
	identify(&card, os);
	r = drv->probe(&card, drv->id_table);
	if (r) {
		printk_("", "probe failed: %d", r);
		return finish(&card, r);
	}
	cw = hw_to_wlan((struct ieee80211_hw *)pci_get_drvdata(&card));
	isopen = true;
	isup = false;
	printk_("", "the driver is there, the card is off");
	return 0;
}

int portable_start(void)
{
	static const struct keep_ops ops = {NULL,    ev_link,  ev_rx,   ev_room,
					    ev_scan, ev_state, ev_anew, ev_signal};
	struct rtw89_dev *d;
	u64 t = osal_ns();
	int r;
	if (!isopen || isup)
		return -EINVAL;
	d = cw->hw.priv;
	ps_level = -1;
	cw->ps = false;
	init_completion(&scan_end_c);
	r = keep_up(&keep, cw, &ops);
	printk_("", "start: %d after %llu ms", r, (osal_ns() - t) / 1000000);
	if (r) {
		wiphy_lock(cw->hw.wiphy);
		rtw89_hci_stop(d);
		rtw89_hci_deinit(d);
		rtw89_mac_pwr_off(d);
		rtw89_hci_reset(d);
		wiphy_unlock(cw->hw.wiphy);
		return r;
	} /* Linux leaves a card on whose start failed half way */
	isup = true;
	osal_sleep_us(200000);
	look_irq("0.2 s after the start");
	{
		wiphy_lock(cw->hw.wiphy);
		u8 ta = rtw89_chip_get_thermal(d, RF_PATH_A),
		   tb = rtw89_chip_get_thermal(d, RF_PATH_B);
		wiphy_unlock(cw->hw.wiphy);
		printk_("", "country tables %.2s, temperature reading %u %u",
			d->regulatory.regd->alpha2, ta, tb);
	}
	return 0;
}

static void net_line(void *a, const struct wlan_net *n)
{
	char s[33];
	int *k = a;
	for (int i = 0; i < n->ssid_len; i++)
		s[i] = n->ssid[i] >= 32 && n->ssid[i] < 127 ? n->ssid[i] : '?';
	s[n->ssid_len] = 0;
	++*k;
	printk_("net ", "%4u MHz %4d dBm %pM%s%s%s%s%s  %s", n->freq, n->signal, n->bssid,
		n->has_rsn   ? n->rsn.akm & RSNBIT(AKM_SAE)
				       ? n->rsn.akm & RSNBIT(AKM_PSK) ? " WPA2/3" : " WPA3"
				       : " WPA2"
		: n->has_wpa ? " WPA1"
		: n->privacy ? " WEP"
			     : " open",
		n->has_rsn && n->rsn.caps & RSN_MFPR ? " MFP" : "", n->ht ? " n" : "",
		n->vht ? " ac" : "", n->he ? " ax" : "", n->ssid_len ? s : "(hidden)");
}

int portable_scan(int kind) /* 1: only listening, 2.4 GHz; 2: everything as Linux scans */
{
	u64 t = osal_ns();
	int r, k = 0;
	if (!isup)
		return -EINVAL;
	while (completion_done(&scan_end_c))
		wait_for_completion(&scan_end_c);
	scan_ok = 0;
	r = wlan_scan(cw, NULL, 0, kind == 1 ? WSCAN_LISTEN24 : WSCAN_6GHZ);
	if (r) {
		printk_("", "scan refused: %d", r);
		return r;
	}
	r = wait_for_completion_timeout(&scan_end_c, msecs_to_jiffies(45000)) && scan_ok > 0
		    ? 0
		    : -ETIMEDOUT;
	printk_("", "%s: %s after %llu ms", kind == 1 ? "listening on 2.4 GHz" : "scan",
		r ? "NOT finished" : "finished", (osal_ns() - t) / 1000000);
	look_irq("so far");
	wlan_networks(cw, net_line, &k);
	printk_("", "%d networks", k);
	return r;
}

int portable_stop(void) /* off, but the driver stays: portable_start may follow */
{
	u64 t = osal_ns();
	if (!isup)
		return -EINVAL;
	look_irq("before the stop");
	isup = false;
	keep_down(&keep);
	printk_("", "stopped after %llu ms", (osal_ns() - t) / 1000000);
	return power_state(&card) == MAC_AX_MAC_OFF ? 0 : -EIO;
}

void portable_abort(void)
{
	if (cw && isup)
		wlan_scan_stop(cw);
} /* a scan that runs ends now */

int portable_close(void)
{
	if (!isopen)
		return -EINVAL;
	if (isup) {
		u64 t = osal_ns();
		look_irq("before the stop");
		keep_down(&keep);
		printk_("", "stopped after %llu ms", (osal_ns() - t) / 1000000);
	}
	isup = isopen = false;
	cw = NULL;
	shim_pci_driver_rtw89_8852ce_driver->remove(&card);
	int r = finish(&card, 0);
	if (!r)
		used = false; /* it is off and as it was found: it may be opened again (after the
				 Mac's sleep) */
	return r;
}

/* ---- the network interface ---- */
unsigned long portable_sizes(void)
{
	return IFC_SIZES;
}

int portable_scan_start(void)
{
	if (isup)
		keep_scan_free(&keep);
	return isup ? wlan_scan(cw, NULL, 0, WSCAN_6GHZ) : -ENETDOWN;
}

struct collect {
	struct rtw_net *n;
	int k, most;
};

static void take(void *a, const struct wlan_net *w)
{
	struct collect *c = a;
	struct rtw_net *n;
	if (c->k >= c->most)
		return;
	n = &c->n[c->k++];
	memset(n, 0, sizeof(*n));
	memcpy(n->bssid, w->bssid, 6);
	n->ssid_len = w->ssid_len;
	memcpy(n->ssid, w->ssid, 32);
	n->signal = w->signal;
	n->freq = w->freq;
	n->age_ms = w->age_ms;
	n->gen = w->he ? 6 : w->vht ? 5 : w->ht ? 4 : 0;
	bool psk = w->has_rsn && w->rsn.akm & (RSNBIT(AKM_PSK) | RSNBIT(AKM_PSK_SHA256)),
	     sae = w->has_rsn && w->rsn.akm & RSNBIT(AKM_SAE);
	n->sec = psk && sae   ? 4
		 : psk        ? 3
		 : sae        ? 5
		 : w->has_rsn ? 6
		 : w->has_wpa ? 2
		 : w->privacy ? 1
			      : 0;
	n->mfp = w->has_rsn && w->rsn.caps & RSN_MFPR;
}

int portable_nets(struct rtw_net *n, int most)
{
	struct collect c = {n, 0, most};
	if (isup)
		wlan_networks(cw, take, &c);
	return c.k;
}

int portable_join(const struct rtw_join *r)
{
	struct wlan_join j = {};
	int e;
	if (!isup)
		return -ENETDOWN;
	if (r->magic != RTW_JOIN_MAGIC || !r->ssid_len || r->ssid_len > 32)
		return -EINVAL;
	j.ssid_len = r->ssid_len;
	memcpy(j.ssid, r->ssid, 32);
	j.has_pmk = r->has_key;
	memcpy(j.pmk, r->key, 32);
	e = keep_join(&keep, &j);
	crypto_wipe(&j, sizeof(j));
	return e;
}

int portable_leave(void)
{
	if (!isup)
		return -ENETDOWN;
	keep_leave(&keep);
	return 0;
}

void portable_mac(unsigned char *a)
{
	memcpy(a, cw->hw.wiphy->perm_addr, 6);
}

void portable_status(struct rtw_status *t)
{
	struct rtw89_dev *d;
	memset(t, 0, sizeof(*t));
	t->on = isup ? 2 : isopen ? 1 : 0;
	if (!isup)
		return;
	d = cw->hw.priv;
	wiphy_lock(cw->hw.wiphy);
	t->scanning = cw->scanning;
	t->state = cw->state;
	t->wanted = keep.want;
	t->link = keep.up;
	t->why = keep.why;
	t->code = keep.code;
	t->error = keep.error;
	t->restarts = keep.restarts;
	t->keyfails = keep.keyfails;
	t->mended = keep.mended;
	t->roams = keep.roams;
	t->renewed[0] = cw->renewed[0];
	t->renewed[1] = cw->renewed[1];
	t->ps = max(ps_level, 0);
	t->ps_lps = rtw89_ps_seen.lps;
	t->ps_low = rtw89_ps_seen.low;
	t->ps_low_ms = (rtw89_ps_seen.low_ns +
			(rtw89_ps_seen.since ? osal_ns() - rtw89_ps_seen.since : 0)) /
		       1000000;
	t->since_ms = keep.since ? (osal_ns() - keep.since) / 1000000 : 0;
	t->rx_frames = keep.rx_frames;
	t->rx_bytes = keep.rx_bytes;
	t->tx_sent = cw->tx_sent;
	t->tx_acked = cw->tx_acked;
	t->tx_dropped = cw->tx_dropped;
	t->rx_bad = cw->rx_bad;
	t->rx_replay = cw->rx_replay;
	t->irqs = shim_irq.irqs;
	t->looks = shim_irq.looks;
	t->found = shim_irq.found;
	memcpy(t->country, d->regulatory.regd->alpha2, 2);
	if (cw->state > WLAN_IDLE && cw->ap) {
		t->beacons = cw->beacons;
		t->quiet_ms = cw->last_rx ? (osal_ns() - cw->last_rx) / 1000000 : ~0u;
		const struct cfg80211_chan_def *c = &cw->vif->bss_conf.chanreq.oper;
		t->freq = c->chan ? c->chan->center_freq : 0;
		t->width = c->width == NL80211_CHAN_WIDTH_160  ? 160
			   : c->width == NL80211_CHAN_WIDTH_80 ? 80
			   : c->width == NL80211_CHAN_WIDTH_40 ? 40
							       : 20;
		t->ssid_len = cw->jn.ssid_len;
		memcpy(t->ssid, cw->jn.ssid, 32);
		memcpy(t->bssid, cw->bssid, 6);
		struct wbss *x;
		spin_lock(&cw->l);
		list_for_each_entry (x, &cw->bss, l)
			if (ether_addr_equal(x->b.bssid, cw->bssid))
				t->signal = x->b.signal / 100;
		spin_unlock(&cw->l);
		if (cw->sta) {
			struct rtw89_sta_link *l =
				rtw89_get_designated_link((struct rtw89_sta *)cw->sta->drv_priv);
			if (l) {
				const struct rate_info *i = &l->ra_report.txrate;
				bool he = i->flags & RATE_INFO_FLAGS_HE_MCS,
				     vht = i->flags & RATE_INFO_FLAGS_VHT_MCS,
				     ht = i->flags & RATE_INFO_FLAGS_MCS;
				t->tx_rate = cfg80211_calculate_bitrate((struct rate_info *)i);
				t->tx_kind = he ? 6 : vht ? 5 : ht ? 4 : 0;
				t->tx_mcs = ht ? i->mcs : he || vht ? i->mcs : -1;
				t->tx_nss = ht ? i->mcs / 8 + 1 : he || vht ? i->nss : 1;
				t->tx_gi = he ? (i->he_gi == NL80211_RATE_INFO_HE_GI_1_6   ? 1600
						 : i->he_gi == NL80211_RATE_INFO_HE_GI_3_2 ? 3200
											   : 800)
					   : i->flags & RATE_INFO_FLAGS_SHORT_GI ? 400
										 : 800;
			}
		}
	}
	wiphy_unlock(cw->hw.wiphy);
}

void *portable_tx_new(unsigned len, unsigned char **data)
{
	struct sk_buff *s;
	if (!isup || len > 1600 || !(s = alloc_skb(len + 128, 0)))
		return NULL;
	skb_reserve(s, 96);
	*data = skb_put(s, len);
	return s;
}

int portable_tx(void *p)
{
	return wlan_send(cw, p);
}

int portable_tx_full(void)
{
	return READ_ONCE(cw->full);
}

int portable_probe(void *os)
{
	static struct pci_dev p;
	struct pci_driver *drv = shim_pci_driver_rtw89_8852ce_driver;
	int r; /* static: too big for a kernel stack */
	if (isopen || !once())
		return -EBUSY;
	identify(&p, os);
	r = drv->probe(&p, drv->id_table);
	if (!r) {
		struct ieee80211_hw *hw = pci_get_drvdata(&p);
		struct rtw89_dev *d = hw->priv;
		printk_("",
			"probe good: chip version %d, firmware %u.%u.%u.%u, address %pM, rfe type "
			"%u, crystal %#x, country '%.2s', streams tx %u rx %u, bands%s%s%s",
			d->hal.cv, d->fw.normal.major_ver, d->fw.normal.minor_ver,
			d->fw.normal.sub_ver, d->fw.normal.sub_idex, d->efuse.addr,
			d->efuse.rfe_type, d->efuse.xtal_cap, d->efuse.country_code, d->hal.tx_nss,
			d->hal.rx_nss, hw->wiphy->bands[NL80211_BAND_2GHZ] ? " 2.4" : "",
			hw->wiphy->bands[NL80211_BAND_5GHZ] ? " 5" : "",
			hw->wiphy->bands[NL80211_BAND_6GHZ] ? " 6 GHz" : "");
		drv->remove(&p);
	} else
		printk_("", "probe failed: %d", r);
	return finish(&p, r);
}

/* ---- for the native interface (src/native) ---- */
static bool no_six; /* macOS is not told of 6 GHz */

int portable_scan_on(const unsigned char *ssid, unsigned char n, int quiet,
		     const unsigned short *freqs, int nf)
{
	if (isup)
		keep_scan_free(&keep);
	return isup ? wlan_scan_on(cw, n ? ssid : NULL, n,
				   (no_six ? 0 : WSCAN_6GHZ) | (quiet ? WSCAN_QUIET : 0), freqs, nf)
		    : -ENETDOWN;
}

struct walk {
	void (*f)(void *, const struct rtw_bss *);
	void *a;
};

static void one(void *a, const struct wlan_net *w)
{
	struct walk *k = a;
	struct rtw_bss b = {.ies = w->ies,
			    .ies_len = w->ies_len,
			    .freq = w->freq,
			    .interval = w->beacon_int,
			    .cap = w->cap,
			    .signal = w->signal,
			    .ssid_len = w->ssid_len,
			    .age_ms = w->age_ms};
	memcpy(b.bssid, w->bssid, 6);
	memcpy(b.ssid, w->ssid, 32);
	k->f(k->a, &b);
}

void portable_walk(void (*f)(void *, const struct rtw_bss *), void *a)
{
	struct walk k = {f, a};
	if (isup)
		wlan_networks(cw, one, &k);
} /* f must be short and not call back */

int portable_try(const struct rtw_try *r)
{
	struct wlan_join j = {};
	int e;
	if (!isup)
		return -ENETDOWN;
	if (!r->ssid_len || r->ssid_len > 32)
		return -EINVAL;
	j.ssid_len = r->ssid_len;
	memcpy(j.ssid, r->ssid, 32);
	j.has_bssid = true;
	memcpy(j.bssid, r->bssid, 6);
	j.has_pmk = r->has_key;
	memcpy(j.pmk, r->key, 32);
	if (r->pw_len > 64)
		return -EINVAL;
	j.pw_len = r->pw_len;
	memcpy(j.pw, r->pw, r->pw_len);
	j.no_sae = !r->sae;
	j.sae_only = r->sae == 2;
	e = keep_try(&keep, &j);
	crypto_wipe(&j, sizeof(j));
	return e;
}

int portable_chans(struct rtw_chan *c, int most)
{
	int k = 0;
	struct wiphy *y;
	if (!cw)
		return 0;
	y = cw->hw.wiphy;
	wiphy_lock(y);
	for (int b = 0; b < NUM_NL80211_BANDS; b++)
		for (int i = 0; y->bands[b] && i < y->bands[b]->n_channels && k < most; i++) {
			const struct ieee80211_channel *h = &y->bands[b]->channels[i];
			if (h->flags & IEEE80211_CHAN_DISABLED ||
			    (no_six && b == NL80211_BAND_6GHZ))
				continue;
			c[k++] = (struct rtw_chan){h->center_freq, h->hw_value,
						   !!(h->flags & IEEE80211_CHAN_NO_IR),
						   !!(h->flags & IEEE80211_CHAN_RADAR),
						   !!(h->flags & IEEE80211_CHAN_INDOOR_ONLY)};
		}
	wiphy_unlock(y);
	return k;
}

void portable_caps(struct rtw_caps *c)
{
	struct ieee80211_supported_band *b;
	memset(c, 0, sizeof(*c));
	if (!cw || !(b = cw->hw.wiphy->bands[NL80211_BAND_5GHZ]))
		return;
	u8 e[CAPS_MAX];
	c->has_ht = caps_ht(b, e) == 28;
	if (c->has_ht)
		memcpy(c->ht, e, 28);
	c->has_vht = caps_vht(b, e) == 14;
	if (c->has_vht)
		memcpy(c->vht, e, 14);
	if (!wlan_no_he && caps_he(b, e, 160) >= 3 + 17 + 8) {
		c->has_he = 1;
		memcpy(c->he_mac, e + 3, 6);
		memcpy(c->he_phy, e + 9, 11);
		memcpy(c->he_mcs, e + 20, 8);
	}
}

void portable_limits(int no_wpa3, int no_wifi6, int no_6ghz)
{
	wlan_no_mfp = no_wpa3;
	wlan_no_he = no_wifi6;
	no_six = no_6ghz || no_wifi6;
}
