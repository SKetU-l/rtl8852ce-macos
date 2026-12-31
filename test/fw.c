// SPDX-License-Identifier: GPL-2.0-only
/* The mock card's firmware and DMA engines, on a thread of their own like the real ones: command
 * answers, scans, transmit rings with their release reports, the receive ring and interrupts.
 * Written from what the driver reads and writes, so it shows that the two halves of our side fit,
 * not that the chip agrees. */
#include "../src/rtw89/core.h"
#include "../src/rtw89/pci.h"
#include "../src/rtw89/reg.h"
#include "../src/rtw89/mac.h"
#include "../src/rtw89/fw.h"
#include "../src/rtw89/txrx.h"
#include "../src/rtw89/phy.h"
#include "user.h"
#include "air.h"
struct fw_state fw;
static osal_thread *thr;
static osal_event *ev;
static volatile int stop;

struct job {
	struct job *next;
	u64 when;
	bool held;
	int ring;
	u32 n;
	void (*call)(u32 a, u32 b);
	u32 a, b;
	u8 d[];
}; /* ring 0: receive, 1: release reports; call: do something at that time */
static struct job *jobs;

static struct {
	u8 *d;
	u32 n;
} pkt[256];

static u8 ppdu;
static u64 scan_until;

static void put(struct job *j)
{
	struct job **q = &jobs;
	mock_lock();
	while (*q && (*q)->when <= j->when)
		q = &(*q)->next;
	j->next = *q;
	*q = j;
	mock_unlock();
	fw_kick();
}

static struct job *job(u32 n, int delay)
{
	struct job *j = user_alloc(sizeof(*j) + n);
	j->n = n;
	j->when = osal_ns() + delay * 1000000ull;
	return j;
}

static void later(int delay, void (*f)(u32, u32), u32 a, u32 b)
{
	struct job *j = job(0, delay);
	j->call = f;
	j->a = a;
	j->b = b;
	put(j);
}

void fw_kick(void)
{
	if (ev)
		osal_event_post(ev);
}

void fw_reset(void)
{
	struct job *j;
	while ((j = jobs)) {
		jobs = j->next;
		user_free(j);
	}
	for (int i = 0; i < 256; i++) {
		user_free(pkt[i].d);
		pkt[i].d = NULL;
		pkt[i].n = 0;
	}
	memset(&fw, 0, sizeof(fw));
	ppdu = 0;
	scan_until = 0;
}

/* ---- towards the driver ---- */
void fw_raw(const void *d, u32 n, bool rpq)
{
	struct job *j = job(n, 0);
	j->ring = rpq;
	memcpy(j->d, d, n);
	put(j);
}

static u64 held_until; /* data for a station that sleeps waits at the access point for the next
			  beacon */

static void deliver(int delay, const void *d1, u32 n1, const void *d2, u32 n2)
{
	struct job *j = job(4 + n1 + n2, delay);
	if (held_until) {
		j->when = held_until;
		j->held = true;
	}
	put_unaligned_le32(RTW89_PCI_RXBD_FS | RTW89_PCI_RXBD_LS | (4 + n1 + n2), j->d);
	memcpy(j->d + 4, d1, n1);
	memcpy(j->d + 4 + n1, d2, n2);
	put(j);
}

void fw_c2h(u8 cls, u8 func, const void *d, u32 n)
{
	u8 b[256];
	struct rtw89_rxdesc_short r = {
		cpu_to_le32(u32_encode_bits(n + 8, AX_RXD_RPKT_LEN_MASK) |
			    u32_encode_bits(RTW89_CORE_RX_TYPE_C2H, AX_RXD_RPKT_TYPE_MASK))};
	put_unaligned_le32(1 | cls << 2 | func << 8, b);
	put_unaligned_le32(n + 8, b + 4);
	memcpy(b + 8, d, n);
	deliver(0, &r, sizeof(r), b, n + 8);
}

void fw_c2h_raw(u32 cat, u32 cls, u32 func, const void *d, u32 n, u32 say)
{
	u8 b[2048];
	if (n > sizeof(b) - 8)
		return;
	struct rtw89_rxdesc_short r = {
		cpu_to_le32(u32_encode_bits(n + 8, AX_RXD_RPKT_LEN_MASK) |
			    u32_encode_bits(RTW89_CORE_RX_TYPE_C2H, AX_RXD_RPKT_TYPE_MASK))};
	put_unaligned_le32((cat & 3) | (cls & 63) << 2 | (func & 255) << 8, b);
	put_unaligned_le32(say, b + 4);
	memcpy(b + 8, d, n);
	deliver(0, &r, sizeof(r), b, n + 8);
}

void fw_rx_frame(const u8 *f, u32 n, const struct fw_rx *how)
{
	static const struct fw_rx plain = {.rate = RTW89_HW_RATE_OFDM6};
	if (!how)
		how = &plain;
	if (fw.lps && fw.no_beacons && n && f[0] == 0x80)
		return;
	held_until =
		fw.lps && n > 1 && (f[0] & 0x0c) == 8 ? (osal_ns() / 102400000 + 1) * 102400000 : 0;
	ppdu = (ppdu + 1) & 7;
	fw.rx_frames++;
	static const u8 z[4];
	u8 b[2600];
	if (n > sizeof(b) - 4)
		return;
	memcpy(b, f, n);
	memcpy(b + n, z, 4); /* the frame's check sum is part of it */
	u32 d1 = u32_encode_bits(ppdu, AX_RXD_PPDU_CNT_MASK) |
		 u32_encode_bits(how->rate, AX_RXD_RX_DATARATE_MASK) |
		 u32_encode_bits(how->bw, AX_RXD_BW_v1_MASK);
	struct rtw89_rxdesc_long l = {
		cpu_to_le32(
			u32_encode_bits(how->say_len ? how->say_len : n + 4, AX_RXD_RPKT_LEN_MASK) |
			u32_encode_bits(RTW89_CORE_RX_TYPE_WIFI, AX_RXD_RPKT_TYPE_MASK) |
			AX_RXD_LONG_RXD),
		cpu_to_le32(d1),
		0,
		cpu_to_le32((how->dec ? AX_RXD_HW_DEC : 0) | (how->icv_err ? AX_RXD_ICV_ERR : 0) |
			    (how->crc_err ? AX_RXD_CRC32_ERR : 0) | AX_RXD_A1_MATCH),
		cpu_to_le32(n ? f[0] >> 2 & 3 : 0),
		cpu_to_le32(u32_encode_bits(how->macid, AX_RXD_MAC_ID_MASK))};
	deliver(how->delay_ms, &l, sizeof(l), b, n + 4);
	if (how->no_ppdu) {
		held_until = 0;
		return;
	}
	struct rtw89_rxdesc_short s = {
		cpu_to_le32(u32_encode_bits(8, AX_RXD_RPKT_LEN_MASK) |
			    u32_encode_bits(RTW89_CORE_RX_TYPE_PPDU_STAT, AX_RXD_RPKT_TYPE_MASK)),
		cpu_to_le32(d1)};
	struct rtw89_phy_sts_hdr h = {
		cpu_to_le32(RTW89_PHY_STS_HDR_W0_VALID |
			    u32_encode_bits(1, RTW89_PHY_STS_HDR_W0_LEN) |
			    u32_encode_bits(how->rssi ?: 140, RTW89_PHY_STS_HDR_W0_RSSI_AVG)),
		cpu_to_le32((how->rssi ?: 140) | (how->rssi ?: 138) << 8)};
	deliver(how->delay_ms, &s, sizeof(s), &h, sizeof(h));
	held_until = 0;
}

/* ---- commands ---- */
static void scan_say(u32 what, u32 chband)
{
	__le32 w[8] = {cpu_to_le32(chband & 0xff) |
			       u32_encode_bits(what, RTW89_C2H_SCANOFLD_W2_RSN),
		       0, 0, u32_encode_bits(chband >> 8, RTW89_C2H_SCANOFLD_W5_BAND)};
	fw_c2h(RTW89_MAC_C2H_CLASS_OFLD, RTW89_MAC_C2H_FUNC_SCANOFLD_RSP, w, 28);
}

static void scan_step(u32 i, u32 on)
{
	if (!fw.scanning)
		return;
	if (i >= fw.nlist) {
		fw.scanning = false;
		fw.nlist = 0;
		if (!fw.no_scan_end)
			scan_say(RTW89_SCAN_END_SCAN_NOTIFY, 0);
		return;
	}
	u32 cb = fw.list[i].ch | fw.list[i].band << 8;
	if (on) {
		scan_say(RTW89_SCAN_ENTER_CH_NOTIFY, cb);
		later(3, scan_step, i, 0);
		return;
	}
	air_scan(fw.list[i].ch, fw.list[i].band, NULL, 0);
	if (fw.list[i].probe)
		for (int k = 0; k < fw.list[i].npkt && k < 8; k++) {
			int id = fw.list[i].pkt[k];
			fw.probes++;
			if (pkt[id].d)
				air_scan(fw.list[i].ch, fw.list[i].band, pkt[id].d, pkt[id].n);
			else
				fw.tx_bad++;
		}
	scan_say(RTW89_SCAN_LEAVE_CH_NOTIFY, cb);
	later(1, scan_step, i + 1, 1);
}

void fw_command(const u8 *p, u32 n)
{
	u32 h0 = get_unaligned_le32(p), h1 = get_unaligned_le32(p + 4),
	    cat = u32_get_bits(h0, H2C_HDR_CAT), cl = u32_get_bits(h0, H2C_HDR_CLASS),
	    fn = u32_get_bits(h0, H2C_HDR_FUNC), seq = h0 >> 24, ret = 0;
	const u8 *d = p + 8;
	u32 len = n - 8;
	fw.cmds++;
	if (u32_get_bits(h1, H2C_HDR_TOTAL_LEN) != n) {
		printk_("BUG: ", "command %u/%u/%u says %u bytes, has %u", cat, cl, fn,
			(u32)u32_get_bits(h1, H2C_HDR_TOTAL_LEN), n);
		mock.fw_bad++;
		return;
	}
	if (h1 & H2C_HDR_REC_ACK) {
		__le32 w = cpu_to_le32(cat | cl << 2 | fn << 8 | seq << 24);
		fw_c2h(RTW89_MAC_C2H_CLASS_INFO, RTW89_MAC_C2H_FUNC_REC_ACK, &w, 4);
	}
	if (cat == H2C_CAT_MAC && cl == H2C_CL_MAC_SEC_CAM && fn == H2C_FUNC_MAC_SEC_UPD) {
		struct fw_key *k = &fw.key[d[0] & 127];
		k->set = true;
		k->type = d[4] & 15;
		memcpy(k->key + (d[1] ? 16 : 0), d + 8, 16);
	}
	if (cat == H2C_CAT_MAC && cl == H2C_CL_MAC_PS && fn == H2C_FUNC_MAC_LPS_PARM) {
		bool on = d[1];
		if (on == fw.lps) {
			printk_("BUG: ", "power saving is %d already", on);
			mock.fw_bad++;
		}
		fw.lps = on;
		fw.lps_n += on;
		mock_lps(d[0], on);
		if (!on)
			for (struct job *j = jobs; j; j = j->next)
				if (j->held)
					j->when = 0;
	} /* what waited comes at once; the list stays in its order as nothing else waits before it
	   */
	if (cat == H2C_CAT_MAC && cl == H2C_CL_MAC_FW_OFLD)
		switch (fn) {
		case H2C_FUNC_PACKET_OFLD: {
			u32 w = get_unaligned_le32(d), id = w & 255, op = w >> 8 & 7, l = w >> 16;
			user_free(pkt[id].d);
			pkt[id].d = NULL;
			pkt[id].n = 0;
			if (op == RTW89_PKT_OFLD_OP_ADD) {
				if (l + 4 != len)
					mock.fw_bad++;
				else {
					pkt[id].d = user_alloc(l);
					memcpy(pkt[id].d, d + 4, l);
					pkt[id].n = l;
				}
			}
			__le32 a = cpu_to_le32(id | op << 8 | (l ? l : 4) << 16);
			fw_c2h(RTW89_MAC_C2H_CLASS_OFLD, RTW89_MAC_C2H_FUNC_PKT_OFLD_RSP, &a, 4);
			break;
		}
		case H2C_FUNC_ADD_SCANOFLD_CH: {
			const struct rtw89_h2c_chinfo *c = (const void *)d;
			if (4u + c->ch_num * c->elem_size * 4u != len) {
				mock.fw_bad++;
				break;
			}
			for (int i = 0; i < c->ch_num && fw.nlist < 64; i++) {
				u32 w0 = le32_to_cpu(c->elem[i].w0),
				    w1 = le32_to_cpu(c->elem[i].w1);
				int k = fw.nlist++;
				fw.list[k].ch = w0 >> 24;
				fw.list[k].band = w1 >> 14 & 3;
				fw.list[k].probe = w1 >> 12 & 1;
				fw.list[k].npkt = w1 >> 8 & 15;
				if (fw.list[k].band < 3)
					fw.chans[fw.list[k].band]++;
				if (fw.list[k].band && !(w1 >> 24 & 1))
					fw.open5++;
				if (fw.list[k].band == 2 && !(w1 >> 24 & 1))
					fw.open6++;
				if (!fw.shortest || (int)(w0 & 255) < fw.shortest)
					fw.shortest = w0 & 255;
				put_unaligned_le32(le32_to_cpu(c->elem[i].w2), fw.list[k].pkt);
				put_unaligned_le32(le32_to_cpu(c->elem[i].w3), fw.list[k].pkt + 4);
			}
			break;
		}
		case H2C_FUNC_SCANOFLD:
			if (get_unaligned_le32(d) >> 20 & 3) {
				fw.scans++;
				fw.scanning = true;
				later(2, scan_step, 0, 1);
			} else {
				bool was = fw.scanning;
				fw.scanning = false;
				fw.nlist = 0;
				if (was && !fw.no_scan_end)
					scan_say(RTW89_SCAN_END_SCAN_NOTIFY, 0);
			}
			break; /* the real one tells the end of a scan that was stopped as well: the
				  driver waits for it */
		}
	if ((h1 & H2C_HDR_DONE_ACK) && !fw.no_done) {
		__le32 w = cpu_to_le32(cat | cl << 2 | fn << 8 | ret << 16 | seq << 24);
		fw_c2h(RTW89_MAC_C2H_CLASS_INFO, RTW89_MAC_C2H_FUNC_DONE_ACK, &w, 4);
	}
}

int fw_channel(int *band)
{
	int f = u32_get_bits(*mock_reg(0x10000 + R_FC0_V1), B_FC0_MSK_V1);
	if (band)
		*band = f < 3000 ? 0 : f < 5950 ? 1 : 2;
	return f;
}

/* ---- rings ---- */
static void tx_one(const struct rtw89_pci_tx_bd_32 *bd)
{
	u32 n = le16_to_cpu(bd->length);
	const u8 *w = user_bus(le32_to_cpu(bd->dma), n);
	static u8 f[12000];
	u32 fl = 0;
	if (!w || n < 40) {
		mock.unknown_dma++;
		return;
	}
	const struct rtw89_txwd_body_v1 *b = (const void *)w;
	u32 o = sizeof(*b), d0 = le32_to_cpu(b->dword0), d1 = le32_to_cpu(b->dword1),
	    d2 = le32_to_cpu(b->dword2), d4 = le32_to_cpu(b->dword4), d5 = le32_to_cpu(b->dword5),
	    na = u32_get_bits(d1, RTW89_TXWD_BODY1_ADDR_INFO_NUM);
	struct fw_tx t = {.f = f, .rate = -1};
	bool ls = false;
	if (d0 & RTW89_TXWD_BODY0_WD_INFO_EN) {
		const struct rtw89_txwd_info *i = (const void *)(w + o);
		u32 i0 = le32_to_cpu(i->dword0);
		if (i0 & RTW89_TXWD_INFO0_USE_RATE)
			t.rate = u32_get_bits(i0, RTW89_TXWD_INFO0_DATA_RATE);
		t.sec = le32_to_cpu(i->dword2) & RTW89_TXWD_INFO2_FORCE_KEY_EN;
		t.cam = le32_to_cpu(i->dword2) & 127;
		t.agg = le32_to_cpu(b->dword3) & RTW89_TXWD_BODY3_AGG_EN;
		if (t.agg)
			fw.ampdu_seen = true;
		o += sizeof(*i);
	}
	u16 seq = get_unaligned_le16(w + o);
	if (!(seq & RTW89_PCI_TXWP_VALID))
		fw.tx_bad++;
	seq &= ~RTW89_PCI_TXWP_VALID;
	o += 8;
	if (o + na * 6 != n) {
		printk_("BUG: ", "transmit page of %u bytes, %u pieces from %u", n, na, o);
		fw.tx_bad++;
		return;
	}
	for (u32 i = 0; i < na; i++, o += 6) {
		u16 lo = get_unaligned_le16(w + o);
		u32 l = lo & 0x7ff,
		    a = get_unaligned_le16(w + o + 2) | (u32)get_unaligned_le16(w + o + 4) << 16;
		const u8 *s = user_bus(a, l);
		if (!s || fl + l > sizeof(f)) {
			mock.unknown_dma++;
			return;
		}
		memcpy(f + fl, s, l);
		fl += l;
		ls = lo >> 15;
	}
	if (!ls || fl != (d2 & 0x3fff)) {
		printk_("BUG: ", "frame of %u bytes, described as %u, last piece %d", fl,
			d2 & 0x3fff, ls);
		fw.tx_bad++;
	}
	t.n = fl;
	t.macid = d2 >> 24 & 127;
	t.qsel = u32_get_bits(d2, RTW89_TXWD_BODY2_QSEL);
	t.keyid = u32_get_bits(d1, RTW89_TXWD_BODY1_SEC_KEYID);
	t.sectype = d1 & 15;
	t.pn[5] = d4 >> 16;
	t.pn[4] = d4 >> 24;
	for (int i = 0; i < 4; i++)
		t.pn[3 - i] = d5 >> 8 * i;
	fw.tx_frames++;

	struct {
		struct rtw89_rxdesc_short d;
		__le32 r;
	} r = {{cpu_to_le32(
		       u32_encode_bits(4, AX_RXD_RPKT_LEN_MASK) |
		       u32_encode_bits(RTW89_CORE_RX_TYPE_TX_REL_HOST, AX_RXD_RPKT_TYPE_MASK))},
	       cpu_to_le32(u32_encode_bits(seq, RTW89_PCI_RPP_SEQ) |
			   u32_encode_bits(fw.tx_status, RTW89_PCI_RPP_TX_STATUS) |
			   u32_encode_bits(t.qsel, RTW89_PCI_RPP_QSEL) | t.macid)};

	u8 rp[4 + sizeof(r)];
	put_unaligned_le32(RTW89_PCI_RXBD_FS | RTW89_PCI_RXBD_LS | sizeof(rp), rp);
	memcpy(rp + 4, &r, sizeof(r));
	fw_raw(rp, sizeof(rp), true);
	if (fw.tx_status == 0)
		air_tx(&t);
}

static void tx_rings(void)
{
	if (fw.hold_tx || !user_master)
		return;
	for (int c = 0; c < RTW89_TXCH_NUM; c++) {
		const struct rtw89_pci_ch_dma_addr *a = &rtw89_pci_ch_dma_addr_set_v1.tx[c];
		if (c == RTW89_TXCH_CH12 || c == RTW89_TXCH_CH10 || c == RTW89_TXCH_CH11)
			continue;
		u32 v = *mock_reg(a->idx);
		u16 host = v & 0xfff, hw = v >> 16 & 0xfff,
		    num = *mock_reg(a->num & ~3) >> (a->num % 4 * 8) & 0xfff;
		if (!num)
			continue;
		int q = (host + num - hw) % num;
		if (q > fw.max_queue)
			fw.max_queue = q;
		while (hw != host) {
			const struct rtw89_pci_tx_bd_32 *bd =
				user_bus(*mock_reg(a->desa_l) + hw * 8ull, 8);
			if (!bd) {
				mock.unknown_dma++;
				break;
			}
			hw = (hw + 1) % num;
			*mock_reg(a->idx) = host | (u32)hw << 16;
			tx_one(bd);
		}
	}
}

static bool rx_put(struct job *j)
{
	const struct rtw89_pci_ch_dma_addr *a = &rtw89_pci_ch_dma_addr_set_v1.rx[j->ring];
	u32 v = *mock_reg(a->idx);
	u16 host = v & 0xfff, hw = v >> 16 & 0xfff,
	    num = *mock_reg(a->num & ~3) >> (a->num % 4 * 8) & 0xfff;
	if (!num || !user_master || !(*mock_reg(R_AX_HAXI_INIT_CFG1) & B_AX_RXHCI_EN_V1)) {
		fw.rx_lost++;
		return true;
	}
	if ((hw + 1) % num == host)
		return false; /* full: the driver has to take some first */
	const struct rtw89_pci_rx_bd_32 *bd = user_bus(*mock_reg(a->desa_l) + hw * 8ull, 8);
	void *b = bd ? user_bus(le32_to_cpu(bd->dma), le16_to_cpu(bd->buf_size)) : NULL;
	if (!b || j->n > le16_to_cpu(bd->buf_size)) {
		mock.unknown_dma++;
		return true;
	}
	memcpy(b, j->d, j->n);
	*mock_reg(a->idx) = host | (u32)((hw + 1) % num) << 16;
	if (mock.low)
		*mock_reg(R_AX_HISR1) |= B_AX_GPIO18_INT_EN;
	else
		*mock_reg(R_AX_HAXI_HISR00) |= j->ring ? B_AX_RPQDMA_INT : B_AX_RXDMA_INT;
	return true;
}

static void run(void *x)
{
	while (!stop) {
		bool irq = false;
		osal_event_wait(ev, 1000);
		mock_lock();
		if (mock.dead) {
			mock_unlock();
			continue;
		}
		tx_rings();
		air_tick();
		for (struct job *j; (j = jobs) && j->when <= osal_ns();) {
			if (!j->call && !rx_put(j))
				break;
			for (struct job **q = &jobs; *q; q = &(*q)->next)
				if (*q == j) {
					*q = j->next;
					break;
				}
			if (j->call)
				j->call(j->a, j->b);
			user_free(j);
		}
		if (*mock_reg(R_AX_HAXI_HISR00) & *mock_reg(R_AX_HAXI_HIMR00)) {
			*mock_reg(R_AX_PCIE_HISR00_V1) |= B_AX_HCI_AXIDMA_INT_EN;
			irq = *mock_reg(R_AX_PCIE_HIMR00_V1) & B_AX_HCI_AXIDMA_INT_EN;
		} else
			*mock_reg(R_AX_PCIE_HISR00_V1) = 0;
		if (*mock_reg(R_AX_HISR0) & *mock_reg(R_AX_HIMR0) &
		    (B_AX_HALT_C2H_INT_EN | B_AX_WDT_TIMEOUT_INT_EN)) {
			*mock_reg(R_AX_PCIE_HISR00_V1) |= B_AX_HS0ISR_IND_INT_EN;
			irq = true;
		}
		if (*mock_reg(R_AX_HISR1) & *mock_reg(R_AX_HIMR1) & B_AX_GPIO18_INT_EN &&
		    *mock_reg(R_AX_PCIE_HIMR00_V1) & B_AX_HS1ISR_IND_INT_EN) {
			*mock_reg(R_AX_PCIE_HISR00_V1) |= B_AX_HS1ISR_IND_INT_EN;
			irq = true;
		}
		mock_unlock();
		if (irq && !fw.no_irq) {
			fw.irqs++;
			user_irq();
		}
	}
}

/* the firmware reports an error and does nothing more */
void fw_error(u32 err)
{
	mock_lock();
	*mock_reg(R_AX_HALT_C2H) = err;
	*mock_reg(R_AX_HALT_C2H_CTRL) = 1;
	*mock_reg(R_AX_HISR0) |= B_AX_HALT_C2H_INT_EN;
	mock_unlock();
	fw_kick();
}

void fw_start(void)
{
	stop = 0;
	ev = osal_event_new();
	thr = osal_thread_start(run, NULL, "mock card");
}

void fw_stop(void)
{
	if (!thr)
		return;
	stop = 1;
	fw_kick();
	osal_thread_join(thr);
	osal_event *e = ev;
	ev = NULL;
	osal_event_free(e);
	thr = NULL;
	fw_reset();
}
