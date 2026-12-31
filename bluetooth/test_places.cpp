// SPDX-License-Identifier: GPL-2.0-only
// test_places BLUETOOTHD_X86: changes the places in a copy in memory, then runs the changed
// function with a stand-in behind it. The real bluetoothd is not touched.
#include <cstdarg>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iterator>
#include <sys/mman.h>
#include <vector>
#include "build/places.h"
#include "realtek.hpp"

enum { PAGE = 4096, SET_ADDRESS = 0xa5, FAILED = 1 };

struct Call {
	int id;
	void *a, *b;
	long c, onStack;
	double real;
};
static std::vector<Call> calls;
static bool aligned = true;

// Stands in for the rest of the function: notes what arrives
extern "C" long standIn(int id, void *a, void *b, ...)
{
	Call call = {id, a, b, 0, 0, 0};

	aligned &= !(reinterpret_cast<uintptr_t>(__builtin_frame_address(0)) & 15);
	if (id != SET_ADDRESS) {
		va_list more;
		va_start(more, b);
		call.c = va_arg(more, long);
		va_arg(more, long);
		call.real = va_arg(more, double);
		va_arg(more, long);
		call.onStack = va_arg(more, long);
		va_end(more);
	}
	calls.push_back(call);
	return id + 1;
}

static int changeAll(uint8_t *part, size_t size, const uint8_t *address)
{
	int count = 0;

	for (size_t at = 0; at + PAGE <= size; at += PAGE)
		count += changePlaces(part + at, at + partOffset, address);
	return count;
}

static bool check(bool good, const char *what)
{
	printf("%s %s\n", good ? "ok    " : "FAILED", what);
	return good;
}

int main(int, char **argv)
{
	const int all = sizeof(places) / sizeof(places[0]);
	const uint8_t address[6] = {1, 2, 3, 4, 5, 0xc6};
	std::ifstream file(argv[1], std::ios::binary);
	const std::vector<uint8_t> clean{std::istreambuf_iterator<char>(file), {}};
	bool good = check(!clean.empty(), "file read");

	auto *part = static_cast<uint8_t *>(mmap(nullptr, clean.size() + PAGE,
						 PROT_READ | PROT_WRITE | PROT_EXEC,
						 MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0));
	if (part == MAP_FAILED)
		return FAILED;
	memcpy(part, clean.data(), clean.size());
	good &= check(changeAll(part, clean.size(), address) == all, "every place changed");
	good &= check(changeAll(part, clean.size(), address) == 0, "nothing changed twice");

	std::vector<uint8_t> other(clean);
	for (const Place &p : places)
		other[p.page - partOffset + p.context] ^= 1;
	good &= check(changeAll(other.data(), other.size(), address) == 0,
		      "unknown pages left alone");

	// Behind the first 18 bytes: undo them, then jump to the stand-in
	static const uint8_t undo[] = {0x48, 0x81, 0xc4, 0x20, 0x01, 0, 0, 0x5b, 0x41, 0x5c,
				       0x41, 0x5e, 0x41, 0x5f, 0x5d, 0x49, 0xbb};
	static const uint8_t go[] = {0x41, 0xff, 0xe3};
	const auto target = reinterpret_cast<uint64_t>(standIn);
	uint8_t *rest = part + entryAt + 18;
	memcpy(rest, undo, sizeof undo);
	memcpy(rest + sizeof undo, &target, sizeof target);
	memcpy(rest + sizeof undo + sizeof target, go, sizeof go);

	const auto send = reinterpret_cast<long (*)(int, void *, void *, ...)>(part + entryAt);
	int a, b;
	bool results = true, arguments = true;
	for (int id : {0x10, 0xab, 0xd7, 0x7e})
		results &= send(id, &a, &b, 33L, 44L, 5.5, 66L, 77L) == id + 1;
	const int expected[] = {0x10, SET_ADDRESS, 0xab, SET_ADDRESS, 0xd7, 0x7e};
	bool order = calls.size() == 6;
	for (size_t i = 0; order && i < calls.size(); i++) {
		const Call &c = calls[i];
		order = c.id == expected[i];
		if (c.id == SET_ADDRESS)
			arguments &= !c.a && !memcmp(c.b, address, sizeof address);
		else
			arguments &= c.a == &a && c.b == &b && c.c == 33 && c.real == 5.5 &&
				     c.onStack == 77;
	}
	good &= check(order, "address sent before each scan, and only there");
	good &= check(arguments, "arguments arrive unchanged");
	good &= check(results, "results come back");
	good &= check(aligned, "stack aligned");
	return good ? 0 : FAILED;
}
