// SPDX-License-Identifier: GPL-2.0-only
/* A pretended RTL8852CE: 1 MB of registers that remember what is written, plus the few that answer
 * by themselves while the card is switched on, its efuse is read and the firmware goes in through
 * the command ring. It checks what the real card would check: right order, right addresses,
 * firmware byte for byte. It is built from what the driver expects, so it proves that our Linux
 * layer carries the driver, not that the chip agrees. */
#include "../src/rtw89/core.h"
#include "../src/rtw89/pci.h"
#include "../src/rtw89/reg.h"
#include "../src/rtw89/mac.h"
#include "../src/rtw89/fw.h"
#include "../src/rtw89/rtw8852c.h"
#include "user.h"
#include "air.h"
struct mock_state mock;

static union {
	u8 b[MOCK_BAR];
	u32 w[MOCK_BAR / 4];
} R;

static u8 cfg[4096], xtal[256], phy[2048], dav[96];
static u32 fwpos, fwlen;
static const u8 *fwdata;
static bool fwrun;
static u32 fwsec, fwseclen;
#define REG(o) R.w[(o) / 4]

static const struct rtw89_pci_ch_dma_addr *ch12(void)
{
	return &rtw89_pci_ch_dma_addr_set_v1.tx[RTW89_TXCH_CH12];
}

/* registers with bits that the card itself sets or clears, whatever was written: finished flags and
 * self-clearing starts */
#define P(r) (0x10000 + (r))

static const struct {
	u32 reg, set, clear;
} answers[] = {{R_AX_SS_CTRL, BIT(31)},
	       {R_AX_ADDR_CAM_CTRL, 0, B_AX_ADDR_CAM_CLR},
	       {R_AX_ADDR_CAM_CTRL_C1, 0, B_AX_ADDR_CAM_CLR},
	       {R_AX_RESPBA_CAM_CTRL, 0, B_AX_BACAM_RST_MASK},
	       {R_AX_RESPBA_CAM_CTRL_C1, 0, B_AX_BACAM_RST_MASK},
	       {R_AX_LTE_CTRL, BIT(29)},
	       {R_AX_DLE_EMPTY0, ~0u},
	       {R_AX_DLE_EMPTY1, ~0u},
	       {R_AX_WDE_DBG_FUN_INTF_CTL, 0, B_AX_WDE_DFI_ACTIVE},
	       {R_AX_PLE_DBG_FUN_INTF_CTL, 0, B_AX_WDE_DFI_ACTIVE},
	       {R_AX_WD_BUF_STATUS, BIT(31)},
	       {R_AX_PL_BUF_STATUS, BIT(31)},
	       {R_AX_WD_CPUQ_OP_STATUS, BIT(31)},
	       {R_AX_PL_CPUQ_OP_STATUS, BIT(31)},
	       {R_AX_GPIO_EXT_CTRL, B_AX_GPIO_IN_9}, /* the radio switch is on */
	       {P(0xc0fc), 1},
	       {P(0xc1fc), 1},
	       {P(0xc0c8), BIT(3)},
	       {P(0xbff8), 0x55, 0xaa},
	       {P(R_DACK_S0P0), BIT(31)},
	       {P(R_DACK_S0P1), BIT(31)},
	       {P(R_DACK_S0P2), BIT(2)},
	       {P(R_DACK_S0P3), BIT(2)},
	       {P(R_DACK_S1P0), BIT(31)},
	       {P(R_DACK_S1P1), BIT(31)},
	       {P(R_DACK_S1P2), BIT(2)},
	       {P(R_DACK_S1P3), BIT(2)}};

/* what the real card has in its registers after power-on, as far as the log of the first hardware
 * step shows it (written values without the bits that the driver sets itself).
 * With these the pretended card is written to exactly like the real one */
static const struct {
	u32 reg, val;
} real[] = {
	{0x00000, 0xd9dcfe80}, {0x00004, 0x50000082}, {0x00008, 0x2000ac21}, {0x00010, 0x00000004},
	{0x00024, 0x0007ff00}, {0x00070, 0x22008024}, {0x00074, 0x000004dd}, {0x00080, 0x80001837},
	{0x00088, 0x00000404}, {0x00090, 0x0001a1b0}, {0x000cc, 0x00000029}, {0x000f0, 0x0c490d3d},
	{0x000f4, 0x00000018}, {0x000fc, 0xc0000052}, {0x001e0, 0x00000000}, {0x00200, 0xf66b18d9},
	{0x00218, 0x00320c80}, {0x002d4, 0x00000f06}, {0x002dc, 0x10f00000}, {0x002e4, 0x60000430},
	{0x002f0, 0x00800000}, {0x01000, 0x00000102}, {0x01010, 0x00080000}, {0x01204, 0x80000000},
	{0x01700, 0x00010000}, {0x03008, 0x000000ab}, {0x0300c, 0x00000001}, {0x03010, 0x00000001},
	{0x03044, 0x00021210}, {0x03804, 0x27410000}, {0x03810, 0x520c0000}, {0x03814, 0xb80d0000},
	{0x03818, 0xd71a4000}, {0x03830, 0x7d430000}, {0x03848, 0x00004010}, {0x03884, 0x27410000},
	{0x03890, 0x520c0000}, {0x03894, 0xb80da653}, {0x03898, 0xf71a4000}, {0x038b0, 0x7d430000},
	{0x038c8, 0x0000400c}, {0x07880, 0x00000004}, {0x08810, 0x00000100}, {0x09a00, 0x00000004}};

static u32 rf[2][256];

static void rf_write(u32 v)
{
	u32 path = u32_get_bits(v, B_SWSI_DATA_PATH_V1) & 1,
	    a = u32_get_bits(v, B_SWSI_DATA_ADDR_V1),
	    m = v & B_SWSI_DATA_BIT_MASK_EN_V1 ? REG(P(R_SWSI_BIT_MASK_V1)) & 0xfffff : 0xfffff;
	rf[path][a] = (rf[path][a] & ~m) | (v & m);
}

static void rf_read(u32 v)
{
	u32 path = u32_get_bits(v, B_SWSI_READ_ADDR_PATH_V1) & 1,
	    a = u32_get_bits(v, B_SWSI_READ_ADDR_ADDR_V1), d = rf[path][a];
	if (a == 0x1c)
		d |= BIT(3);
	if (a == RR_DCK1)
		d |= RR_DCK1_DONE;
	REG(P(R_SWSI_V1)) = d | B_SWSI_R_DATA_DONE_V1;
}

static osal_mutex *mm;
struct mock_efuse mock_ef = MOCK_EFUSE; /* stays as it is over mock_reset */
static u32 rnd_;

static u8 rnd(void)
{
	rnd_ = rnd_ * 1664525 + 1013904223;
	return rnd_ >> 16;
}

static void efuse_make(void)
{
	static u8 log[2048];
	struct rtw8852c_efuse *m = (void *)log;
	u32 p = 4;
	static const u8 mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
	memset(log, 0xff, sizeof(log));
	memset(phy, 0xff, sizeof(phy));
	memcpy(m->e.mac_addr, mac, 6);
	m->rfe_type = mock_ef.rfe;
	m->xtal_k = mock_ef.xtal;
	m->country_code[0] = mock_ef.country[0];
	m->country_code[1] = mock_ef.country[1];
	rnd_ = mock_ef.seed;
	if (mock_ef.cal) { /* measured at the factory: every card has these */
		struct rtw8852c_tssi_offset *t[] = {&m->path_a_tssi, &m->path_b_tssi};
		for (int i = 0; i < 2; i++)
			for (u32 k = 0; k < sizeof(*t[i]); k++)
				((u8 *)t[i])[k] = 0x20 + rnd() % 32;
		m->path_a_therm = 0x24;
		m->path_b_therm = 0x26;
		for (int i = 0; i < TSSI_MCS_6G_CH_GROUP_NUM; i++)
			m->bw40_1s_tssi_6g_a[i] = 0x22 + i % 8,
			m->bw40_1s_tssi_6g_b[i] = 0x24 + i % 8;
		m->rx_gain_2g_ofdm = 0x12;
		m->rx_gain_2g_cck = 0xf1;
		m->rx_gain_5g_low = 0x2e;
		m->rx_gain_5g_mid = 0x11;
		m->rx_gain_5g_high = 0;
		m->rx_gain_6g_l0 = 0xef;
		m->rx_gain_6g_h1 = 0x78;
		m->rx_gain_6g_uh0 = 0x88;
		for (u32 a = 0x590; a < 0x5e0; a++)
			phy[a] = rnd() &
				 0x3f; /* physical part (phycap): tssi, thermal and bias trim */
	}
	memset(dav, 0xff, sizeof(dav));
	if (mock_ef.dav == 1) {
		static const u8 d[] = {0xff, 0xff, 0xff, 0xff, 0x30, 0x0e, 0x12,
				       0x34, 0x30, 0x1c, 1,    2,    3,    4};
		memcpy(dav, d, sizeof(d));
	} /* the small second efuse: 96 bytes, 16 of contents */
	if (mock_ef.dav == 2)
		for (u32 i = 4; i < sizeof(dav); i += 2)
			dav[i] = 0x30, dav[i + 1] = 0x0f;
	if (mock_ef.dav == 3)
		for (u32 i = 4; i < sizeof(dav); i += 10) {
			dav[i] = 0x3f;
			dav[i + 1] = 0xf0;
			for (u32 k = 2; k < 10 && i + k < sizeof(dav); k++)
				dav[i + k] = 0x55;
		}
	if (mock_ef.raw == 1)
		return;
	if (mock_ef.raw == 2) {
		for (u32 i = 0; i < sizeof(phy); i++)
			phy[i] = rnd();
		return;
	}
	for (u32 b = 0; b < 256; b++) {
		u8 we = 0xf;
		for (int i = 0; i < 4; i++)
			if (log[b * 8 + 2 * i] != 0xff || log[b * 8 + 2 * i + 1] != 0xff)
				we &= ~BIT(i);
		if (we == 0xf)
			continue;
		phy[p++] = 0x30 | b >> 4;
		phy[p++] = b << 4 | we;
		for (int i = 0; i < 4; i++)
			if (!(we & BIT(i))) {
				phy[p++] = log[b * 8 + 2 * i];
				phy[p++] = log[b * 8 + 2 * i + 1];
			}
	}
	if (mock_ef.raw == 3)
		while (p < rtw8852c_chip_info.physical_efuse_size)
			phy[p++] = 0x30; /* never ends: the last entry points behind the map */
}

void mock_reset(void)
{
	if (!mm)
		mm = osal_mutex_new();
	fw_reset();
	memset(&R, 0, sizeof(R));
	memset(cfg, 0, sizeof(cfg));
	memset(xtal, 0, sizeof(xtal));
	memset(&mock, 0, sizeof(mock));
	memset(rf, 0, sizeof(rf));
	mock.cv = mock_ef.cv;
	fwdata = NULL;
	fwsec = 0;
	fwrun = false;
	cfg[0] = 0xec;
	cfg[1] = 0x10;
	cfg[2] = 0x52;
	cfg[3] = 0xc8;
	cfg[0x70 + 18] = 0x12;
	cfg[0x70 + 19] = 0x10;
	efuse_make();
	cfg[0x80] = (mock_ef.link & 1 ? 2 : 0);
	cfg[0x81] = mock_ef.link & 2 ? 1 : 0;
	if (mock_ef.link & 4)
		cfg[0x168] = 0x0f;
	if (mock_ef.link & 8)
		cfg[0x82] = 0x11;
	for (unsigned i = 0; i < ARRAY_SIZE(real); i++)
		REG(real[i].reg) = real[i].val;
	REG(R_AX_SYS_PW_CTRL) |= B_AX_RDY_SYSPWR;
	R.b[R_AX_SYS_WL_EFUSE_CTRL] = mock_ef.no_autoload ? 0 : B_AX_AUTOLOAD_SUS;
	REG(0x00F0) |= mock.cv << 12;
	R.b[0x38be] |= 0x00;
	R.b[0x38bf] |= 0x18;
	R.b[0x383e] |= 0xa0;
	R.b[0x383f] |= 0x00;
	cfg[0x99] = 4; /* the bus receiver's own calibration, as in the real log; latency reports
			  allowed by the system */
	REG(R_AX_SCOREBOARD) = mock_ef.bt;
	if (mock_ef.link & 16)
		R.b[R_RAC_DIRECT_OFFSET_G1 + RAC_ANA09 * RAC_MULT +
		    1] = R.b[R_RAC_DIRECT_OFFSET_G2 + RAC_ANA09 * RAC_MULT + 1] = 0xff,
		    R.b[R_RAC_DIRECT_OFFSET_G1 + RAC_ANA09 * RAC_MULT] =
			    R.b[R_RAC_DIRECT_OFFSET_G2 + RAC_ANA09 * RAC_MULT] = 0xff;
	REG(R_AX_WDE_INI_STATUS) = WDE_MGN_INI_RDY;
	REG(R_AX_PLE_INI_STATUS) = PLE_MGN_INI_RDY;
	xtal[XTAL_SI_CTRL] = 0;
}

unsigned int mock_cfg_read(int r, int s)
{
	u32 v = 0;
	memcpy(&v, cfg + r, s);
	return v;
}

void mock_cfg_write(int r, int s, unsigned int v)
{
	mock.cfg_writes++;
	if (mock.trace)
		printk_("", "cfg[%#x] <- %#x (%d)", r, v, s);
	memcpy(cfg + r, &v, s);
}

void mock_lock(void)
{
	osal_mutex_lock(mm);
}

void mock_unlock(void)
{
	osal_mutex_unlock(mm);
}

/* the computer starts anew, or the driver is loaded anew; the card had power all the time and keeps
 * everything */
void mock_revive(void)
{
	mock_lock();
	int p = mock.powered, cv = mock.cv, tr = mock.trace;
	memset(&mock, 0, sizeof(mock));
	mock.powered = p;
	mock.cv = cv;
	mock.trace = tr;
	fwdata = NULL;
	mock_unlock();
}

u32 *mock_reg(u32 off)
{
	return &REG(off);
}

u32 mock_rf(int path, int reg)
{
	return rf[path][reg];
}

static u32 rtw89_pci_info_bdram_reg(void)
{
	return R_AX_PCIE_INIT_CFG1;
}

static void fw_status(int st)
{
	REG(R_AX_WCPU_FW_CTRL) = (REG(R_AX_WCPU_FW_CTRL) & ~B_AX_WCPU_FWDL_STS_MASK) |
				 FIELD_PREP(B_AX_WCPU_FWDL_STS_MASK, st);
}

/* one packet of the command ring */
static void h2c(const u8 *p, u32 n)
{
	u32 d0 = get_unaligned_le32(p), len = u32_get_bits(d0, AX_RXD_RPKT_LEN_MASK),
	    type = u32_get_bits(d0, AX_RXD_RPKT_TYPE_MASK);
	if (++mock.h2c == mock.gone_packet) {
		mock.dead = 1;
		return;
	}
	p += sizeof(struct rtw89_rxdesc_short);
	n -= sizeof(struct rtw89_rxdesc_short);
	if (len != n) {
		printk_("BUG: ", "command: descriptor says %u bytes, ring says %u", len, n);
		mock.fw_bad++;
		return;
	}
	if (fwrun) {
		if (type != RTW89_CORE_RX_TYPE_H2C)
			mock.fw_bad++;
		else
			fw_command(p, n);
		return;
	}
	if (!fwdata && type == RTW89_CORE_RX_TYPE_H2C) { /* firmware header */
		osal_size fl;
		const u8 *file = osal_firmware("rtw89/rtw8852c_fw-2.bin", &fl);
		const struct rtw89_fw_hdr *h = (const void *)(p + 8);
		u32 hn = n - 8;
		if (hn < 40) {
			mock.fw_bad++;
			return;
		}
		if (!(R.b[R_AX_WCPU_FW_CTRL] & B_AX_H2C_PATH_RDY))
			mock.fw_bad++;
		/* find the image in the file: equal but for the part size, which the driver writes
		 * in (dword 7) */
		for (osal_size o = 0; o + hn < fl; o += 8)
			if (!memcmp(file + o, h, 28) &&
			    !memcmp(file + o + 32, p + 8 + 32, hn - 32)) {
				fwdata = file + o;
				break;
			}
		if (!fwdata) {
			mock.fw_bad++;
			fw_status(RTW89_FWDL_CHECKSUM_FAIL);
			return;
		}
		mock.fw_headers++;
		fwpos = 0;
		fwsec = 0;
		fwseclen = 0;
		R.b[R_AX_WCPU_FW_CTRL] |= B_AX_FWDL_PATH_RDY;
		return;
	}
	if (!fwdata) {
		mock.fw_bad++;
		return;
	}
	{
		const struct rtw89_fw_hdr *h = (const void *)fwdata;
		u32 nsec = le32_get_bits(h->w6, FW_HDR_W6_SEC_NUM),
		    hdr = sizeof(*h) + nsec * sizeof(h->sections[0]), base = hdr, total = 0, i;
		if (le32_get_bits(h->w7, FW_HDR_W7_DYN_HDR))
			base = le32_get_bits(h->w3, FW_HDR_W3_LEN);
		for (i = 0; i < nsec; i++) {
			total += le32_get_bits(h->sections[i].w1, FWSECTION_HDR_W1_SEC_SIZE) +
				 (le32_get_bits(h->sections[i].w1, FWSECTION_HDR_W1_CHECKSUM)
					  ? FWDL_SECTION_CHKSUM_LEN
					  : 0);
		}
		if (type != RTW89_CORE_RX_TYPE_FWDL)
			mock.fw_bad++;
		if (fwpos + n > total || memcmp(fwdata + base + fwpos, p, n)) {
			mock.fw_bad++;
		}
		if (mock.break_fw && fwpos > total / 2) {
			fw_status(RTW89_FWDL_CHECKSUM_FAIL);
			return;
		}
		fwpos += n;
		mock.fw_bytes += n;
		mock.fw_sections++;
		if (fwpos == total) {
			mock.fw_done++;
			mock.powered = 2;
			if (!mock.fw_bad)
				R.b[R_AX_UDM1 + 1] |= 0x90;
			fwrun = !mock.fw_bad;
			fw_status(mock.fw_bad ? RTW89_FWDL_CHECKSUM_FAIL
					      : RTW89_FWDL_WCPU_FW_INIT_RDY);
			fwdata = NULL;
		}
	}
}

static void ring(void)
{
	const struct rtw89_pci_ch_dma_addr *a = ch12();
	u32 v = REG(a->idx);
	u16 host = v & 0xfff, hw = v >> 16 & 0xfff;
	u16 num = R.w[a->num / 4] >> (a->num % 4 * 8) & 0xfff;
	if (!user_master) {
		printk_("BUG: ", "ring used without bus master");
		return;
	}
	if (!num) {
		printk_("BUG: ", "ring used without a size");
		return;
	}
	while (hw != host) {
		const struct rtw89_pci_tx_bd_32 *bd = user_bus(REG(a->desa_l) + hw * 8ull, 8);
		u32 n;
		const u8 *p;
		if (!bd) {
			mock.unknown_dma++;
			break;
		}
		n = le16_to_cpu(bd->length);
		p = user_bus(le32_to_cpu(bd->dma), n);
		if (!p) {
			mock.unknown_dma++;
			break;
		}
		if (!(le16_to_cpu(bd->opt) & RTW89_PCI_TXBD_OPT_LS))
			mock.fw_bad++;
		h2c(p, n);
		hw = (hw + 1) % num;
	}
	REG(a->idx) = host | (u32)hw << 16;
}

/* low power: the ring indices are handed over in the handshake registers, everything else is
 * without a clock */
static u32 hsk(u32 b)
{
	static const u8 tx[] = {0, 1, 2, 3, 8, RTW89_TXCH_CH12};
	int i = ((int)b - R_AX_DRV_FW_HSK_0) / 4;
	return b < R_AX_DRV_FW_HSK_0 || b > R_AX_DRV_FW_HSK_7 ? 0
	       : i < 6 ? rtw89_pci_ch_dma_addr_set_v1.tx[tx[i]].idx
		       : rtw89_pci_ch_dma_addr_set_v1.rx[i - 6].idx;
}

static u32 low_reg(u32 b, unsigned long o, const char *what)
{
	u32 r = hsk(b);
	if (r && fwrun) {
		if (!mock.low) {
			if (mock.low_bad++ < 8)
				printk_("BUG: ", "handshake register %#x %s while awake", b, what);
			return b;
		}
		return r;
	}
	if (!mock.low)
		return b;
	switch (b) {
	case R_AX_PCIE_HRPWM_V1:
	case R_AX_PCIE_CRPWM:
	case R_AX_LDM:
	case R_AX_RPWM:
	case R_AX_PCIE_HIMR00_V1:
	case R_AX_PCIE_HISR00_V1:
	case R_AX_HIMR0:
	case R_AX_HISR0:
	case R_AX_HIMR1:
	case R_AX_HISR1:
	case R_AX_HAXI_HIMR00:
	case R_AX_HALT_C2H:
	case R_AX_HALT_C2H_CTRL:
		return b;
	}
	if (mock.low_bad++ < 8)
		printk_("BUG: ", "register %#lx %s in low power", o, what);
	return b;
}

static void rpwm(u32 v) /* the driver's wish; bit 15 changes with every one */
{
	static u32 last;
	u32 seq = u32_get_bits(v, PS_RPWM_SEQ_NUM), st = v & PS_RPWM_STATE;
	if (!mock.lows && !mock.wakes)
		last = ~v;
	if (!((v ^ last) & PS_RPWM_TOGGLE))
		printk_("BUG: ", "the wish %#x without a change of its bit", v);
	last = v;
	REG(R_AX_RPWM) = v;
	if (v & PS_RPWM_NOTIFY_WAKE) {
		mock.wakes++;
		return;
	}
	if (mock.low_deaf)
		return;
	if (st >= RTW89_MAC_RPWM_REQ_PWR_STATE_CLK_GATED) {
		if (!fw.lps) {
			printk_("BUG: ", "low power without power saving");
			mock.low_bad++;
		}
		mock.low = 1;
		mock.lows++;
		REG(R_AX_LDM) |= B_AX_EN_32K;
		return;
	}
	mock.low = 0;
	REG(R_AX_LDM) &= ~B_AX_EN_32K;
	u32 c = REG(R_AX_PCIE_CRPWM);
	REG(R_AX_PCIE_CRPWM) =
		u32_encode_bits(u32_get_bits(c, PS_CPWM_SEQ_NUM) + 1, PS_CPWM_SEQ_NUM) |
		u32_encode_bits(seq, PS_CPWM_RSP_SEQ_NUM) | st;
}

void mock_lps(int macid, bool on) /* the firmware's own part: awake is reported in the mailbox and
				     in the register of the receiver's power */
{
	u32 m = 0xeu << (4 * macid);
	if (on) {
		REG(R_AX_PPWRBIT_SETTING) |= m;
		return;
	}
	REG(R_AX_PPWRBIT_SETTING) &= ~m;
	if (mock.no_leave_ack)
		return;
	REG(R_AX_C2HREG_DATA0_V1) =
		u32_encode_bits(RTW89_FWCMD_C2HREG_FUNC_PS_LEAVE_ACK, RTW89_C2HREG_HDR_FUNC_MASK) |
		u32_encode_bits(2, RTW89_C2HREG_HDR_LEN_MASK) |
		u32_encode_bits(macid, RTW89_C2HREG_PS_LEAVE_ACK_MACID);
	REG(R_AX_C2HREG_DATA1_V1) = 0;
	REG(R_AX_C2HREG_CTRL_V1) = 1;
}

static unsigned int do_read(unsigned long o, int s)
{
	u32 v = 0;
	mock.reads++;
	if (mock.gone_after && !--mock.gone_after)
		mock.dead = 1;
	if (mock.dead)
		return s == 4 ? ~0u : s == 2 ? 0xffff : 0xff; /* card fell off the bus */
	{
		u32 r = low_reg(o & ~3u, o, "read");
		if (r != (o & ~3u)) {
			memcpy(&v, R.b + r + (o & 3), s);
			return v;
		}
	}
	for (unsigned i = 0; i < ARRAY_SIZE(answers); i++)
		if (answers[i].reg == (o & ~3ul))
			REG(answers[i].reg) =
				(REG(answers[i].reg) & ~answers[i].clear) | answers[i].set;
	if ((o & ~3ul) == R_AX_IC_PWR_STATE)
		u32p_replace_bits(&REG(R_AX_IC_PWR_STATE),
				  mock.powered ? MAC_AX_MAC_ON : MAC_AX_MAC_OFF,
				  B_AX_WLMAC_PWR_STE_MASK); /* the driver asks first whether
							       somebody left it on */
	memcpy(&v, R.b + o, s);
	return v;
}

static void do_write(unsigned long o, int s, unsigned int v)
{
	u32 b = o & ~3u;
	mock.writes++;
	if (mock.gone_write && !--mock.gone_write)
		mock.dead = 1;
	if (mock.dead)
		return;
	if (mock.trace)
		printk_("", "reg[%05lx] <- %0*x", o, s * 2, v);
	{
		u32 r = low_reg(b, o, "written");
		if (r != b) {
			memcpy(R.b + r + (o & 3), &v, s);
			if (r == ch12()->idx)
				ring();
			fw_kick();
			return;
		}
	}
	if (b == ch12()->idx) {
		if (s != 2 || (o & 3))
			printk_("BUG: ", "ring index written with %d bytes at %#lx", s, o);
		memcpy(R.b + o, &v, s);
		ring();
		return;
	}
	u32 old = REG(b);
	memcpy(R.b + o, &v, s);
	v = REG(b);
	for (int i = 0; i < RTW89_TXCH_NUM; i++)
		if (b == rtw89_pci_ch_dma_addr_set_v1.tx[i].idx) {
			if (s != 2 || (o & 3))
				printk_("BUG: ", "ring index written with %d bytes at %#lx", s, o);
			fw_kick();
			return;
		}
	switch (b) {
	case R_AX_PCIE_HRPWM_V1:
		if (fwrun)
			rpwm(v & 0xffff);
		break;
	case R_AX_HAXI_HISR00:
		REG(b) = old & ~v;
		return; /* writing 1 clears */
	case R_AX_HISR0:
	case R_AX_HISR1:
		REG(b) = old & ~v;
		return;
	case R_AX_PCIE_HIMR00_V1:
	case R_AX_HAXI_HIMR00:
		if (v)
			fw_kick();
		break;
	case R_AX_RXBD_RWPTR_CLR_V1:
		if (v & 1)
			REG(R_AX_RXQ_RXBD_IDX_V1) = 0;
		if (v & 2)
			REG(R_AX_RPQ_RXBD_IDX_V1) = 0;
		REG(b) = 0;
		break;
	case R_AX_SYS_PW_CTRL:
		if ((v & B_AX_APFN_ONMAC) && !mock.no_power) {
			mock.was_on += !!mock.powered;
			mock.powered = 1;
			v &= ~B_AX_APFN_ONMAC;
		}
		if (v & B_AX_APFM_OFFMAC) {
			if (mock.no_off)
				mock.no_off--;
			else {
				mock.powered = 0;
				mock.low = 0;
				fwrun = false;
				v &= ~B_AX_APFM_OFFMAC;
			}
		}
		REG(b) = v | B_AX_RDY_SYSPWR;
		break;
	case R_AX_WLAN_XTAL_SI_CTRL:
		if (v & B_AX_WL_XTAL_SI_CMD_POLL) {
			if (mock.no_xtal) {
				mock.no_xtal--;
				break;
			}
			u8 a = u32_get_bits(v, B_AX_WL_XTAL_SI_ADDR_MASK),
			   d = u32_get_bits(v, B_AX_WL_XTAL_SI_DATA_MASK),
			   m = u32_get_bits(v, B_AX_WL_XTAL_SI_BITMASK_MASK);
			if (u32_get_bits(v, B_AX_WL_XTAL_SI_MODE_MASK) == XTAL_SI_NORMAL_WRITE) {
				xtal[a] = (xtal[a] & ~m) | (d & m);
				if (a == XTAL_SI_CTRL)
					xtal[a] |= XTAL_SI_RDY;
				xtal[XTAL_SI_READ_VAL] =
					dav[((xtal[XTAL_SI_CTRL] & XTAL_SI_HIGH_ADDR_MASK) << 8 |
					     xtal[XTAL_SI_LOW_ADDR]) %
					    sizeof(dav)];
				if (a == XTAL_SI_CTRL &&
				    (xtal[a] & XTAL_SI_MODE_SEL_MASK) == 0x80) {
					printk_("BUG: ", "programming the efuse");
					mock.fw_bad++;
				}
			} else
				u32p_replace_bits(&v, xtal[a], B_AX_WL_XTAL_SI_DATA_MASK);
			REG(b) = v & ~B_AX_WL_XTAL_SI_CMD_POLL;
		}
		break;
	case P(R_SWSI_DATA_V1):
		rf_write(v);
		break;
	case P(R_SWSI_READ_ADDR_V1):
		rf_read(v);
		break;
	case R_AX_TXBD_RWPTR_CLR1:
		for (int i = 0; i < 11; i++)
			if (v & BIT(i))
				REG(rtw89_pci_ch_dma_addr_set_v1.tx[i < 10 ? i : RTW89_TXCH_CH12]
					    .idx) = 0;
		REG(b) = 0;
		break;
	case R_AX_EFUSE_CTRL:
		if (v & B_AX_EF_MODE_SEL_MASK) {
			printk_("BUG: ", "efuse in another mode than reading");
			mock.fw_bad++;
		}
		REG(b) = (v & ~0xffu) | B_AX_EF_RDY |
			 phy[u32_get_bits(v, B_AX_EF_ADDR_MASK) & 0x7ff];
		break;
	case R_AX_DBI_FLAG & ~3: {
		u8 f = v >> 16;
		u32 a = (v & 0xffc);
		if (f & (B_AX_DBI_WFLAG >> 16))
			for (int i = 0; i < 4; i++)
				if (v >> (12 + i) & 1)
					cfg[a + i] = R.b[R_AX_DBI_WDATA + i];
		if (f & (B_AX_DBI_RFLAG >> 16))
			memcpy(R.b + R_AX_DBI_RDATA, cfg + a, 4);
		REG(b) = v & 0xff00ffff;
		break;
	}
	case R_AX_PLATFORM_ENABLE:
		if (!(v & B_AX_WCPU_EN)) {
			fwdata = NULL;
			fwrun = false;
			mock.low = 0;
			REG(R_AX_LDM) &= ~B_AX_EN_32K;
		} else if (REG(R_AX_WCPU_FW_CTRL) & B_AX_WCPU_FWDL_EN) {
			R.b[R_AX_WCPU_FW_CTRL] |= B_AX_H2C_PATH_RDY;
			fw_status(RTW89_FWDL_FWDL_ONGOING);
		}
		break;
	case R_AX_H2CREG_CTRL_V1:
		if (v & 1) {
			u32 w0 = REG(R_AX_H2CREG_DATA0_V1);
			REG(b) = 0;
			if (!mock.no_mbox && mock.powered == 2 &&
			    u32_get_bits(w0, RTW89_H2CREG_HDR_FUNC_MASK) ==
				    RTW89_FWCMD_H2CREG_FUNC_GET_FEATURE) {
				REG(R_AX_C2HREG_DATA0_V1) =
					u32_encode_bits(RTW89_FWCMD_C2HREG_FUNC_PHY_CAP,
							RTW89_C2HREG_HDR_FUNC_MASK) |
					u32_encode_bits(4, RTW89_C2HREG_HDR_LEN_MASK) |
					u32_encode_bits(mock_ef.rx, RTW89_C2HREG_PHYCAP_W0_RX_NSS);
				REG(R_AX_C2HREG_DATA1_V1) =
					u32_encode_bits(mock_ef.tx, RTW89_C2HREG_PHYCAP_W1_TX_NSS);
				REG(R_AX_C2HREG_DATA3_V1) =
					u32_encode_bits(mock_ef.ant_tx,
							RTW89_C2HREG_PHYCAP_W3_ANT_TX_NUM) |
					u32_encode_bits(mock_ef.ant_rx,
							RTW89_C2HREG_PHYCAP_W3_ANT_RX_NUM);
				REG(R_AX_C2HREG_CTRL_V1) = 1;
			}
		}
		break;
	}
	{
		const struct rtw89_page_regs *pr = rtw8852c_chip_info.page_regs;
		if (b == pr->pub_page_ctrl2)
			REG(pr->pub_page_info2) = u32_encode_bits(
				u32_get_bits(v, B_AX_PUBPG_ALL_MASK), B_AX_PUB_AVAL_PG_MASK);
	}
	if (b == rtw89_pci_info_bdram_reg())
		REG(b) &= ~B_AX_RST_BDRAM;
}

unsigned int mock_read(unsigned long o, int s)
{
	mock_lock();
	u32 v = do_read(o, s);
	mock_unlock();
	return v;
}

void mock_write(unsigned long o, int s, unsigned int v)
{
	mock_lock();
	do_write(o, s, v);
	mock_unlock();
}
