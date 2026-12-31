// SPDX-License-Identifier: GPL-2.0-only
// rtlbt info | load DIR
//
// Gives the Bluetooth radio of the RTL8852CE (USB 0bda:c85c) its firmware, from user space.
//
// The radio starts with a small program in ROM; the real one has to be sent after every power-on.
// The protocol and the file format follow Linux's drivers/bluetooth/btrtl.c.
//
//   info   prints the version, sends nothing
//   load   sends rtl8852cu_fw_v2.bin and rtl8852cu_config.bin from DIR if the radio still runs
//          its ROM
//
// Result: 0 done, 2 radio not reachable, 3 no answer, 4 not an RTL8852C, 5 no ROM version,
// 6 no firmware for this chip in the file, 7 or 8 failed while sending.
#import <Foundation/Foundation.h>
#import <IOKit/usb/IOUSBLib.h>
#import <IOUSBHost/IOUSBHost.h>

enum { VENDOR = 0x0bda, PRODUCT = 0xc85c, REALTEK = 0x005d };
enum { ROM_LMP = 0x8852, ROM_HCI = 0x000c }; // what an RTL8852C answers before it has firmware
enum { PIECE = 252 };                        // bytes of firmware in one command

enum {
	READ_VERSION = 0x1001,
	VENDOR_DOWNLOAD = 0xfc20,
	VENDOR_READ = 0xfc61,
	VENDOR_ROM_VERSION = 0xfc6d,
};

static IOUSBHostInterface *radio;
static IOUSBHostPipe *events;

static uint16_t le16(const uint8_t *p)
{
	return (uint16_t)(p[0] | p[1] << 8);
}

static uint32_t le32(const uint8_t *p)
{
	return le16(p) | (uint32_t)le16(p + 2) << 16;
}

// Sends a command and waits for its answer. Returns the length of the answer after the opcode, or
// -1; at most cap bytes of it are copied to answer.
static int command(uint16_t opcode, const void *arg, uint8_t len, uint8_t *answer, int cap)
{
	NSError *error = nil;
	NSMutableData *data = [NSMutableData dataWithLength:3 + len];
	uint8_t *b = data.mutableBytes;

	b[0] = opcode & 255;
	b[1] = opcode >> 8;
	b[2] = len;
	if (len)
		memcpy(b + 3, arg, len);

	IOUSBDeviceRequest request = {.bmRequestType = 0x20, .wLength = (uint16_t)data.length};
	if (![radio sendDeviceRequest:request
				 data:data
		     bytesTransferred:NULL
		    completionTimeout:5
				error:&error]) {
		printf("command 0x%04x: %s\n", opcode, error.localizedDescription.UTF8String);
		return -1;
	}

	for (int i = 0; i < 16; i++) {
		NSMutableData *event = [radio ioDataWithCapacity:512 error:&error];
		NSUInteger got = 0;

		// An interrupt pipe takes no time limit; alarm() in main ends a program that waits
		// for ever.
		if (!event || ![events sendIORequestWithData:event
					    bytesTransferred:&got
					   completionTimeout:0
						       error:&error]) {
			printf("answer to 0x%04x: %s\n", opcode,
			       error.localizedDescription.UTF8String);
			return -1;
		}
		const uint8_t *e = event.bytes;
		if (got >= 6 && e[0] == 0x0f && le16(e + 4) == opcode && e[2]) {
			printf("command 0x%04x refused: status 0x%02x\n", opcode, e[2]);
			return -1;
		}
		if (got < 5 || e[0] != 0x0e || le16(e + 3) != opcode)
			continue; // some other event
		const int n = (int)got - 5;
		memcpy(answer, e + 5, (size_t)MIN(n, cap));
		return n;
	}
	return -1;
}

struct version {
	uint16_t hci, maker, lmp;
};

static bool read_version(struct version *v)
{
	uint8_t a[9];

	if (command(READ_VERSION, NULL, 0, a, sizeof a) != sizeof a || a[0])
		return false;
	*v = (struct version){.hci = le16(a + 2), .maker = le16(a + 5), .lmp = le16(a + 7)};
	printf("version: hci 0x%04x, lmp 0x%04x, maker 0x%04x\n", v->hci, v->lmp, v->maker);
	return true;
}

// No driver takes the radio, so nobody has chosen its USB configuration, and its interfaces appear
// only after that.
static void configure(void)
{
	NSError *error = nil;
	NSMutableDictionary *match = CFBridgingRelease(IOServiceMatching("IOUSBHostDevice"));

	match[@"idVendor"] = @(VENDOR);
	match[@"idProduct"] = @(PRODUCT);
	io_service_t service = IOServiceGetMatchingService(
		kIOMainPortDefault, (CFDictionaryRef)CFBridgingRetain(match));
	if (!service)
		return;
	NSNumber *now = CFBridgingRelease(IORegistryEntryCreateCFProperty(
		service, CFSTR("kUSBCurrentConfiguration"), NULL, 0));
	if (now.intValue) {
		IOObjectRelease(service);
		return;
	}
	IOUSBHostDevice *device = [[IOUSBHostDevice alloc] initWithIOService:service
								     options:0
								       queue:nil
								       error:&error
							     interestHandler:nil];
	if (![device configureWithValue:1 matchInterfaces:YES error:&error])
		printf("cannot configure the radio: %s\n", error.localizedDescription.UTF8String);
	[device destroy];
	usleep(300000);
}

static int number(io_service_t service, CFStringRef key, IOOptionBits options)
{
	NSNumber *n = CFBridgingRelease(
		IORegistryEntrySearchCFProperty(service, kIOServicePlane, key, NULL, options));
	return n ? n.intValue : -1;
}

static bool open_radio(void)
{
	const IOOptionBits up = kIORegistryIterateParents | kIORegistryIterateRecursively;
	NSError *error = nil;
	io_iterator_t all;
	io_service_t found = 0;

	if (IOServiceGetMatchingServices(kIOMainPortDefault,
					 IOServiceMatching("IOUSBHostInterface"), &all))
		return false;
	for (io_service_t s; !found && (s = IOIteratorNext(all));) {
		if (number(s, CFSTR("idVendor"), up) == VENDOR &&
		    number(s, CFSTR("idProduct"), up) == PRODUCT &&
		    number(s, CFSTR("bInterfaceNumber"), 0) == 0)
			found = s;
		else
			IOObjectRelease(s);
	}
	IOObjectRelease(all);
	if (!found) {
		puts("no RTL8852CE Bluetooth radio on USB");
		return false;
	}
	radio = [[IOUSBHostInterface alloc] initWithIOService:found
						      options:0
							queue:nil
							error:&error
					      interestHandler:nil];
	events = [radio copyPipeWithAddress:0x81 error:&error];
	if (!events)
		printf("cannot open the radio (is bluetoothd using it?): %s\n",
		       error.localizedDescription.UTF8String);
	return events != nil;
}

// The parts of the file that are for this ROM and key, in the order of their priority.
//
// File: "RTBTCore", 8 bytes version, number of sections; each section: type, length, number of
// parts, 2 bytes; each part: ROM version + 1, priority, key, 1 byte, length, data. Numbers are
// little endian; the file ends with a fixed signature.
static NSData *select_parts(NSData *file, uint8_t eco, uint8_t key)
{
	static const uint8_t signature[] = {0x51, 0x04, 0xfd, 0x77};
	enum { SECURE = 3, MOST = 64 };
	struct part {
		uint8_t priority;
		uint32_t at, len;
	} parts[MOST];
	const uint8_t *b = file.bytes;
	int count = 0;

	if (file.length < 64 || file.length > 1 << 20 || memcmp(b, "RTBTCore", 8) ||
	    memcmp(b + file.length - 4, signature, 4))
		return nil;

	const uint32_t end = (uint32_t)file.length - 7, sections = le32(b + 16);
	uint32_t at = 20;
	for (uint32_t s = 0; s < sections && at + 8 <= end; s++) {
		const uint32_t type = le32(b + at), len = le32(b + at + 4);
		uint32_t p = at + 8;

		if (len > end - p)
			return nil;
		const uint32_t stop = at = p + len;
		if (type < 1 || type > SECURE || (type == SECURE && !key) || len < 4)
			continue;
		const uint16_t n = le16(b + p);
		p += 4;
		for (uint16_t i = 0; i < n && p + 8 <= stop; i++) {
			const uint8_t *h = b + p;
			const struct part part = {h[1], p + 8, le32(h + 4)};

			if (part.len > stop - part.at)
				return nil;
			p = part.at + part.len;
			if (h[0] != eco || (type == SECURE && h[2] != key))
				continue;
			if (count == MOST)
				return nil;
			int k = count++;
			for (; k && parts[k - 1].priority > part.priority; k--)
				parts[k] = parts[k - 1];
			parts[k] = part;
		}
	}
	if (!count)
		return nil;
	NSMutableData *out = [NSMutableData new];
	for (int i = 0; i < count; i++)
		[out appendBytes:b + parts[i].at length:parts[i].len];
	return out;
}

static bool download(NSData *firmware)
{
	const uint8_t *b = firmware.bytes;
	const size_t len = firmware.length, pieces = len / PIECE + 1;
	uint8_t number = 0, answer[8];

	for (size_t i = 0; i < pieces; i++) {
		const bool last = i == pieces - 1;
		const size_t n = last ? len % PIECE : PIECE;
		uint8_t piece[1 + PIECE];

		// 0 to 0x7f, then again from 1; the top bit marks the last piece
		piece[0] = number | (last ? 0x80 : 0);
		number = number == 0x7f ? 1 : number + 1;
		memcpy(piece + 1, b + i * PIECE, n);
		if (command(VENDOR_DOWNLOAD, piece, (uint8_t)(n + 1), answer, sizeof answer) != 2 ||
		    answer[0]) {
			printf("piece %zu of %zu refused\n", i + 1, pieces);
			return false;
		}
	}
	printf("%zu bytes sent\n", len);
	return true;
}

static int run(NSString *folder)
{
	static const uint8_t read_key[] = {0x10, 0xa4, 0xad, 0x00, 0xb0};
	struct version v;
	uint8_t a[8], rom, key = 0;

	configure();
	if (!open_radio())
		return 2;
	if (!read_version(&v))
		return 3;
	if (v.lmp != ROM_LMP) {
		if (v.maker != REALTEK)
			return 4;
		puts("the firmware is running already");
		return 0;
	}
	if (v.hci != ROM_HCI) {
		puts("not an RTL8852C");
		return 4;
	}
	if (command(VENDOR_ROM_VERSION, NULL, 0, a, sizeof a) != 2 || a[0])
		return 5;
	rom = a[1];
	if (command(VENDOR_READ, read_key, sizeof read_key, a, sizeof a) == 3 && !a[0])
		key = a[1];
	printf("ROM %u, key %u\n", rom, key);
	if (!folder)
		return 0;

	NSString *path = [folder stringByAppendingPathComponent:@"rtl8852cu_fw_v2.bin"];
	NSData *parts = select_parts([NSData dataWithContentsOfFile:path], rom + 1, key);
	NSData *config = [NSData
		dataWithContentsOfFile:[folder
					       stringByAppendingPathComponent:@"rtl8852cu_config.bin"]];
	if (!parts || !config) {
		puts("no firmware for this chip, or no configuration, in the folder");
		return 6;
	}
	NSMutableData *firmware = [parts mutableCopy];
	if (!key) // a chip with a key takes only what is signed
		[firmware appendData:config];
	if (!download(firmware))
		return 7;
	return read_version(&v) ? 0 : 8;
}

int main(int argc, char **argv)
{
	@autoreleasepool {
		const bool info = argc == 2 && !strcmp(argv[1], "info");
		const bool load = argc == 3 && !strcmp(argv[1], "load");

		// make check: rtlbt select FILE ECO KEY OUT, without the radio
		if (argc == 6 && !strcmp(argv[1], "select")) {
			NSData *parts = select_parts([NSData dataWithContentsOfFile:@(argv[2])],
						     (uint8_t)atoi(argv[3]),
						     (uint8_t)atoi(argv[4]));
			return ![parts writeToFile:@(argv[5]) atomically:NO];
		}
		if (!info && !load) {
			puts("rtlbt info | load DIR");
			return 1;
		}
		setvbuf(stdout, NULL, _IOLBF, 0);
		alarm(40);
		return run(load ? @(argv[2]) : nil);
	}
}
