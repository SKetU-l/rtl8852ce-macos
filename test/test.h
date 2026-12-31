/* SPDX-License-Identifier: GPL-2.0-only */
/* the smallest test frame */
#include <shim.h>
#include "user.h"
int printf(const char *, ...) __printf(1, 2);
extern int t_bad, t_n;
#define CHECK(c)                                                              \
	do {                                                                  \
		t_n++;                                                        \
		if (!(c)) {                                                   \
			t_bad++;                                              \
			printf("FAILED %s:%d: %s\n", __FILE__, __LINE__, #c); \
		}                                                             \
	} while (0)
#define CHECKF(c, f, a...)                                                                \
	do {                                                                              \
		t_n++;                                                                    \
		if (!(c)) {                                                               \
			t_bad++;                                                          \
			printf("FAILED %s:%d: %s: " f "\n", __FILE__, __LINE__, #c, ##a); \
		}                                                                         \
	} while (0)
void t_shim(void);
void t_probe(void);
void t_crypto(void);
void t_supp(void);
void t_sae(void);
void t_wpa3(void);
void t_wpa3_damage(void);
void t_wpa3_keep(void);
void t_he(void);
void t_six(void);
void t_net(void);
void t_roam(void);
void t_power(void);
void t_oom(int from, int step, int wpa3);
void t_variants(int only);
void t_left(int step);
void t_step(void);
void t_keep(void);
void t_ba(void);
void t_rekey(void);
void t_mend(void);
void t_stack(void);
void t_nonsense(int only);
void t_rounds(int n);
