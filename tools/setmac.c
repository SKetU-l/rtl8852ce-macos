// SPDX-License-Identifier: GPL-2.0-only
/* setmac aa:bb:cc:dd:ee:ff (as root): tells the driver the card's own address, before level 1 */
#include <stdio.h>
#include <sys/sysctl.h>

int main(int argc, char **argv)
{
	unsigned char mac[6];
	int end = 0;
	if (argc != 2 ||
	    sscanf(argv[1], "%2hhx:%2hhx:%2hhx:%2hhx:%2hhx:%2hhx%n", &mac[0], &mac[1], &mac[2],
		   &mac[3], &mac[4], &mac[5], &end) != 6 ||
	    argv[1][end]) {
		fprintf(stderr, "setmac aa:bb:cc:dd:ee:ff\n");
		return 2;
	}
	if (sysctlbyname("debug.rtw89n_mac", NULL, NULL, mac, sizeof(mac))) {
		perror("debug.rtw89n_mac");
		return 1;
	}
	return 0;
}
