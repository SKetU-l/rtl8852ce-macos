/* SPDX-License-Identifier: GPL-2.0-only */
/* between osal_user.c, mock.c and the tests; no system header */
#define MOCK_BAR 0x100000
extern int osal_quiet, osal_fail_after, user_master, user_enabled, user_no_fw;
extern long osal_live, osal_dma_live, osal_warnings;
extern char osal_logbuf[];
extern const char *user_fw_path;
void user_log_clear(void);
void *user_bus(unsigned long long bus, unsigned long n);
void user_irq(void);
void user_dma_left(int max);
void user_mem_mark(int show);
void *user_alloc(unsigned long n);
void user_free(void *p); /* the pretended card's own memory: never refused, not counted */
unsigned int mock_read(unsigned long off, int size);
void mock_write(unsigned long off, int size, unsigned int v);
unsigned int mock_cfg_read(int reg, int size);
void mock_cfg_write(int reg, int size, unsigned int v);
void mock_reset(void);
int user_ap_got(void), user_ap_last(const void *p, unsigned long n);
void user_ap_send(const unsigned char *p, unsigned long n), user_hold(int on),
	user_mac(unsigned char *p), user_psk(const char *pw, const char *ssid, unsigned char *key);
void user_air_start(void), user_air_stop(void);
int user_air_probes(void), user_air_bad(void);
void user_stack_report(void);
void mock_revive(void);

extern struct mock_state {
	int fw_done, fw_sections, fw_headers, fw_bad, h2c, powered, trace, cv;
	unsigned long fw_bytes;
	int low, low_bad, lows, wakes, low_deaf, no_leave_ack;
	int unknown_dma; /* low: the card is in its own low power state: only a few registers may be
			    touched. low_deaf: it does not answer the wish to change; no_leave_ack:
			    nor "awake again" */
	int break_fw, dead, no_power, no_mbox, gone_after, gone_packet, gone_write, no_off, no_xtal,
		was_on;
	long reads, writes, cfg_writes;
} mock;

void *osal_dma_alloc_u(unsigned long n, unsigned long long *bus);
void osal_dma_free_u(void *p, unsigned long n); /* the test's own DMA memory, for test/fakekern */

/* what the pretended card has in its efuse and answers about itself. raw: 1 empty, 2 noise, 3
 * without an end. dav: 1 ordinary, 2 without an end, 3 points far outside. link: 1 ASPM L1, 2 clock
 * request, 4 L1 substates allowed by the system, 8 first generation speed, 16 receiver already
 * adjusted; bt: what the Bluetooth half says (scoreboard) */
struct mock_efuse {
	char country[2];
	unsigned char rfe, xtal, cal, raw, no_autoload, cv, rx, tx, ant_rx, ant_tx;
	unsigned seed;
	unsigned char dav, link;
	unsigned bt;
};
extern struct mock_efuse mock_ef;
#define MOCK_EFUSE                                                                               \
	{"\xff\xff", 1, 0x5f, 1, 0, 0, 1, 2, 2, 2, 2, 1, 0, 7} /* like the card of this computer \
								*/
