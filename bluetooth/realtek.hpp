// SPDX-License-Identifier: GPL-2.0-only
// Changes the places of places.h in a page of bluetoothd as macOS reads it from the disk; the file
// itself stays as it is. A place is changed only if it and the bytes around it are the known ones.
#pragma once

// Returns the number of places changed. offset: of the page in the file.
static inline int changePlaces(uint8_t *page, uint64_t offset, const uint8_t address[6])
{
	int count = 0;

	for (unsigned i = 0; i < sizeof(places) / sizeof(places[0]); i++) {
		const Place &p = places[i];
		bool same = p.page == offset;

		for (uint32_t k = 0; same && k < p.contextLength; k++)
			same = page[p.context + k] == p.was[k];
		if (!same)
			continue;
		for (uint32_t k = 0; k < p.length; k++)
			page[p.at + k] = p.now[k];
		if (i == 0) // the hook, with the address it sends at its end
			for (int k = 0; k < 6; k++)
				page[addressAt + k] = address[k];
		count++;
	}
	return count;
}

#ifdef KERNEL
#include <sys/random.h>
#include <sys/sysctl.h>

static uint8_t realtekAddress[6];
static bool realtekOn;
static int realtekCount;
SYSCTL_DECL(_debug);
SYSCTL_INT(_debug, OID_AUTO, rtlbt_places, CTLFLAG_RD | CTLFLAG_LOCKED, &realtekCount, 0,
	   "places changed in bluetoothd for the Realtek radio since the start");

static void realtekStart()
{
	// a "static random" address, new at each start: nothing about the computer is in it
	read_random(realtekAddress, sizeof(realtekAddress));
	realtekAddress[5] |= 0xc0;
	realtekAddress[0] |= 1;
	realtekOn = !checkKernelArgument("-rtlbtoff");
	sysctl_register_oid(&sysctl__debug_rtlbt_places);
}

static void realtekPage(const void *data, uint64_t offset)
{
	if (!realtekOn)
		return;
	const int n = changePlaces(static_cast<uint8_t *>(const_cast<void *>(data)), offset,
				   realtekAddress);
	if (n)
		OSAddAtomic(n, &realtekCount);
}
#endif
