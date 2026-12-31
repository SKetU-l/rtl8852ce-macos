// SPDX-License-Identifier: GPL-2.0-only
// btkeep [once]: keeps the changed pieces of bluetoothd readable
//
// BlueToolFixup changes pages of bluetoothd as they are read. When macOS later drops a neighbour of
// such a page and reads it again, APFS checks the whole piece of 16 KB, meets the changed page and
// refuses ("Data hash mismatch"); bluetoothd then dies with a bus error, at every start.
//
// So every few seconds each of these pieces is used, which keeps macOS from dropping it. A piece
// that is only partly there is thrown away whole and read again, which APFS accepts. (Locking the
// pages does not work: macOS forbids it for a program that runs.)
#include <fcntl.h>
#include <libkern/OSByteOrder.h>
#include <mach-o/fat.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include "build/pages.h"

enum { PIECE = 0x4000, PAGE = 0x1000, PAGES = PIECE / PAGE };
enum { COUNT = sizeof(pages) / sizeof(pages[0]) };

static void say(const char *what, int count)
{
	char when[32];
	const time_t now = time(NULL);

	strftime(when, sizeof when, "%F %T", localtime(&now));
	printf("%s btkeep: %s (%d)\n", when, what, count);
	fflush(stdout);
}

static int pages_there(char *piece)
{
	char state[PAGES] = {0};
	int count = 0;

	mincore(piece, PIECE, state);
	for (int i = 0; i < PAGES; i++)
		count += state[i] & 1;
	return count;
}

// Reads the piece as bluetoothd does, but gets an error instead of a bus error
static int readable(char *piece)
{
	static char copy[PIECE];
	mach_vm_size_t got = 0;

	return !mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)piece, PIECE,
				       (mach_vm_address_t)copy, &got) &&
	       got == PIECE;
}

// 0: was all there, 1: read again, -1: refused
static int keep(char *piece)
{
	const int whole = pages_there(piece) == PAGES;

	for (int i = 0; !whole && i < 20; i++) {
		msync(piece, PIECE, MS_INVALIDATE | MS_SYNC);
		if (readable(piece))
			break;
		usleep(20000);
	}
	if (!readable(piece))
		return -1;
	for (int i = 0; i < PAGES; i++)
		(void)*(volatile char *)(piece + i * PAGE);
	return !whole;
}

static off_t x86_part(int fd)
{
	struct {
		struct fat_header head;
		struct fat_arch arch[8];
	} fat;

	if (pread(fd, &fat, sizeof fat, 0) != sizeof fat ||
	    OSSwapBigToHostInt32(fat.head.magic) != FAT_MAGIC)
		return 0;
	for (unsigned i = 0; i < OSSwapBigToHostInt32(fat.head.nfat_arch) && i < 8; i++)
		if (OSSwapBigToHostInt32(fat.arch[i].cputype) == CPU_TYPE_X86_64)
			return OSSwapBigToHostInt32(fat.arch[i].offset);
	return 0;
}

int main(int argc, char **argv)
{
	const int once = argc > 1 && !strcmp(argv[1], "once");
	const int fd = open("/usr/sbin/bluetoothd", O_RDONLY);
	const off_t part = fd < 0 ? 0 : x86_part(fd);
	char *pieces[COUNT];

	if (!part) {
		say("bluetoothd is not as expected", 0);
		return 0;
	}
	for (int i = 0; i < COUNT; i++) {
		pieces[i] = mmap(NULL, PIECE, PROT_READ | PROT_EXEC, MAP_SHARED, fd,
				 (part + pages[i]) & ~(off_t)(PIECE - 1));
		if (pieces[i] == MAP_FAILED) {
			perror("mmap");
			return 1;
		}
	}
	for (int first = 1;; first = 0) {
		int again = 0, refused = 0;

		for (int i = 0; i < COUNT; i++) {
			const int result = keep(pieces[i]);

			again += result > 0;
			refused += result < 0;
		}
		if (refused)
			say("pieces refused", refused);
		else if (again)
			say("pieces read again", again);
		else if (first)
			say("all pieces there", COUNT);
		if (once)
			return refused != 0;
		sleep(5);
	}
}
