// SPDX-License-Identifier: GPL-2.0-only
/* wifitest FIRMWARE PART: runs one part of the tests; test/run.sh runs all of them side by side.
 * -v shows the driver's log */
#include "test.h"
int t_bad, t_n;
int strcmp(const char *, const char *);
void t_sae_dump(void);
void t_nap(void);

static void crypto(void)
{
	t_crypto();
	t_supp();
	t_sae();
	t_shim();
	t_probe();
}

static void variants(void)
{
	t_variants(-1);
}

static void left(void)
{
	t_left(97);
}

static void robust(void)
{
	t_nonsense(0);
	t_step();
	t_keep();
}

static void aggregation(void)
{
	t_ba();
	t_rekey();
	t_mend();
}

static void wpa3(void)
{
	t_wpa3();
	t_wpa3_damage();
}

static void wifi6(void)
{
	t_he();
	t_six();
	t_power();
}

static void oom(void)
{
	t_oom(0, 37, 0);
}

static void oom_wpa3(void)
{
	t_oom(0, 41, 1);
}

static void rounds(void)
{
	t_rounds(12);
}

static const struct {
	const char *name;
	void (*run)(void);
} parts[] = {
	{"crypto", crypto},
	{"net", t_net},
	{"variants", variants},
	{"left", left},
	{"robust", robust},
	{"aggregation", aggregation},
	{"wpa3", wpa3},
	{"roaming", t_roam},
	{"wpa3_keep", t_wpa3_keep},
	{"wifi6", wifi6},
	{"oom", oom},
	{"oom_wpa3", oom_wpa3},
	{"rounds", rounds},
	{"saedump", t_sae_dump},
};

int main(int n, char **a)
{
	if (n < 3)
		return 2;
	user_fw_path = a[1];
	osal_quiet = n < 4 || strcmp(a[3], "-v");
	for (unsigned i = 0; i < ARRAY_SIZE(parts); i++)
		if (!strcmp(a[2], parts[i].name)) {
			parts[i].run();
			if (parts[i].run != t_sae_dump)
				printf("%d checks, %d failed\n", t_n, t_bad);
			return t_bad != 0;
		}
	return 2;
}
