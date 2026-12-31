// SPDX-License-Identifier: GPL-2.0-only
/* The first hardware step against the pretended card: rtw89_pci_probe and rtw89_pci_remove,
 * unchanged Linux code. */
#include "test.h"
#include "../src/rtw89/core.h"
extern struct pci_driver *shim_pci_driver_rtw89_8852ce_driver;

static int probe(struct pci_dev *p)
{
	memset(p, 0, sizeof(*p));
	p->vendor = 0x10ec;
	p->device = 0xc852;
	p->subsystem_vendor = 0x103c;
	p->subsystem_device = 0x88e5;
	return shim_pci_driver_rtw89_8852ce_driver->probe(
		p, shim_pci_driver_rtw89_8852ce_driver->id_table);
}

void t_probe(void)
{
	static struct pci_dev p;
	int tr = mock.trace;
	long live = osal_live, dma = osal_dma_live;
	int r;
	static const u8 mac[6] = {0x02, 0x11, 0x22, 0x33, 0x44, 0x55};
	mock_reset();
	mock.trace = tr;
	user_log_clear();
	shim_start();
	r = probe(&p);
	CHECKF(r == 0, "%d", r);
	if (r) {
		printf("%s", osal_logbuf);
		return;
	}
	struct ieee80211_hw *hw = pci_get_drvdata(&p);
	struct rtw89_dev *d = hw->priv;
	CHECKF(mock.fw_done == 1 && !mock.fw_bad && !mock.unknown_dma, "done %d bad %d dma %d",
	       mock.fw_done, mock.fw_bad, mock.unknown_dma);
	CHECK(mock.powered == 0);
	CHECK(!memcmp(d->efuse.addr, mac, 6) && d->efuse.rfe_type == 1 &&
	      d->efuse.xtal_cap == 0x5f && (u8)d->efuse.country_code[0] == 0xff &&
	      !memcmp(d->regulatory.regd->alpha2, "00", 2));
	CHECK(hw->wiphy->bands[NL80211_BAND_2GHZ] && hw->wiphy->bands[NL80211_BAND_5GHZ] &&
	      hw->wiphy->bands[NL80211_BAND_6GHZ]);
	CHECKF(osal_warnings == 0, "%ld", osal_warnings);
	printf("probe: %d packets, %lu bytes of firmware, version %u.%u.%u.%u, chip version %d\n",
	       mock.h2c, mock.fw_bytes, d->fw.normal.major_ver, d->fw.normal.minor_ver,
	       d->fw.normal.sub_ver, d->fw.normal.sub_idex, d->hal.cv);
	shim_pci_driver_rtw89_8852ce_driver->remove(&p);
	shim_devres_release(&p.dev);
	shim_stop();
	CHECKF(osal_live == live, "%ld blocks left", osal_live - live);
	CHECKF(osal_dma_live == dma, "%ld DMA blocks left", osal_dma_live - dma);
	CHECK(!user_enabled);

	/* everything that can go wrong: the driver must give up by itself, with all memory back,
	 * the card off and no bus mastering */
	static const struct {
		const char *what;
		int no_power, break_fw, no_mbox, dead, gone, nofw, packet;
	} bad[] = {{"does not switch on", 1},
		   {"refuses the firmware", 0, 1},
		   {"firmware silent", 0, 0, 1},
		   {"not there (all ones)", 0, 0, 0, 1},
		   {"vanishes early", 0, 0, 0, 0, 300},
		   {"vanishes while the firmware goes in", 0, 0, 0, 0, 0, 0, 100},
		   {"no firmware file", 0, 0, 0, 0, 0, 1}};

	for (unsigned i = 0; i < ARRAY_SIZE(bad); i++) {
		const char *path = user_fw_path;
		mock_reset();
		mock.no_power = bad[i].no_power;
		mock.break_fw = bad[i].break_fw;
		mock.no_mbox = bad[i].no_mbox;
		mock.dead = bad[i].dead;
		mock.gone_after = bad[i].gone;
		mock.gone_packet = bad[i].packet;
		user_no_fw = bad[i].nofw;
		live = osal_live;
		dma = osal_dma_live;
		user_log_clear();
		shim_start();
		u64 t0 = osal_ns();
		r = probe(&p);
		u64 ms = (osal_ns() - t0) / 1000000;
		shim_devres_release(&p.dev);
		shim_stop();
		printf("card %s: %d after %llu ms, %d packets\n", bad[i].what, r, ms, mock.h2c);
		CHECK(r < 0);
		CHECK(osal_live == live && osal_dma_live == dma);
		CHECK(!user_enabled && !user_master);
		user_no_fw = 0;
		user_fw_path = path;
	}
	/* memory runs out at the n-th request */
	int n, step = 1;
	for (n = 0; n < 4000; n += step) {
		mock_reset();
		live = osal_live;
		dma = osal_dma_live;
		user_log_clear();
		shim_start();
		osal_fail_after = n;
		r = probe(&p);
		int used = osal_fail_after < 0;
		osal_fail_after = -1;
		if (!r)
			shim_pci_driver_rtw89_8852ce_driver->remove(&p);
		shim_devres_release(&p.dev);
		shim_stop();
		CHECKF(osal_live == live && osal_dma_live == dma, "request %d: %ld, %ld left", n,
		       osal_live - live, osal_dma_live - dma);
		CHECK(!user_enabled);
		if (!used)
			break;
		if (n > 60)
			step = 37;
	}
	printf("memory failure tried up to request %d\n", n);
}
