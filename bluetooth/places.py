# SPDX-License-Identifier: GPL-2.0-only
"""places.py HOOK.o OUT_DIR [BLUETOOTHD]

Finds the places in this Mac's own bluetoothd that have to change for the RTL8852C, and writes
OUT_DIR/places.h (for the kernel extension), pages.h (for btkeep) and bluetoothd.x86_64 (for the
test). Nothing of Apple's is part of this repository; bluetoothd is only read.

Every place is checked against the page hashes in Apple's signature. With any other bluetoothd
than the one below this stops: the places have to be looked up again for each macOS version.
"""
import hashlib
import pathlib
import struct
import subprocess
import sys

BUILD = '25G429'  # macOS 26.7.4
PAGE = 4096
CPU_X86_64 = 0x1000007

# offsets in the x86_64 part
FREE = 0xAA3800  # unused, zero
SEND_COMMAND = 0x1734A8
SEND_COMMAND_START = bytes.fromhex('554889e5415741564154534881ec20010000')
SMALL = [
    # The optional second page of the event mask: the radio refuses it, and bluetoothd gives up.
    ('page2', 0x17131E, b'\x0c', b'\xff'),
    # No wait for a change to the 2 Mbit/s speed.
    ('phy', 0x216871, b'\x74', b'\xeb'),
    # No wait for "data length change".
    ('length', 0x2169B4, b'\x74', b'\xeb'),
    # A radio that macOS does not know may report only five kinds of low-energy events; bit 6 adds
    # "data length change".
    ('events', 0xA74D61, b'\x1f', b'\x5f'),
]
# pages that BlueToolFixup's own patches change in this bluetoothd
FIXUP_PAGES = [0xE9000, 0x1E3000, 0x33B000, 0x379000]


def x86_part(path):
    data = path.read_bytes()
    for i in range(struct.unpack_from('>I', data, 4)[0]):
        cpu, _, offset, size, _ = struct.unpack_from('>5I', data, 8 + 20 * i)
        if cpu == CPU_X86_64:
            return offset, bytearray(data[offset:offset + size])
    sys.exit(f'{path}: no x86_64 part')


def page_hashes(part):
    """Apple's SHA-256 of every page, from the code directory."""
    at = 32
    for _ in range(struct.unpack_from('<I', part, 16)[0]):
        command, size, signature = struct.unpack_from('<3I', part, at)
        if command == 0x1D:
            break
        at += size
    else:
        sys.exit('bluetoothd is not signed')
    for i in range(struct.unpack_from('>I', part, signature + 8)[0]):
        blob = signature + struct.unpack_from('>I', part, signature + 16 + 8 * i)[0]
        if struct.unpack_from('>I', part, blob)[0] == 0xFADE0C02 and part[blob + 36] == 32:
            first = blob + struct.unpack_from('>I', part, blob + 16)[0]
            count = struct.unpack_from('>I', part, blob + 28)[0]
            return [bytes(part[first + 32 * n:first + 32 * n + 32]) for n in range(count)]
    sys.exit('no SHA-256 code directory')


def jump(at, to):
    return b'\xe9' + struct.pack('<i', to - (at + 5))


def hook_code(object_file):
    dump = subprocess.run(['otool', '-X', '-t', object_file], capture_output=True, text=True,
                          check=True).stdout
    code = bytearray()
    for line in dump.splitlines():
        code += bytes.fromhex(''.join(line.split()[1:]))
    original = code.index(b'\xcc' * 23)
    n = len(SEND_COMMAND_START)
    code[original:original + n] = SEND_COMMAND_START
    code[original + n:original + 23] = jump(FREE + original + n, SEND_COMMAND + n)
    return bytes(code), FREE + original + 23


def main():
    out = pathlib.Path(sys.argv[2])
    path = pathlib.Path(sys.argv[3] if len(sys.argv) > 3 else '/usr/sbin/bluetoothd')
    offset, part = x86_part(path)
    hook, address = hook_code(sys.argv[1])
    entry = jump(SEND_COMMAND, FREE) + b'\x90' * (len(SEND_COMMAND_START) - 5)
    places = [('hook', FREE, bytes(len(hook)), hook),
              ('entry', SEND_COMMAND, SEND_COMMAND_START, entry)] + SMALL

    # While the extension runs, reading the file gives the changed pages: undo that first.
    page_of = lambda at: at // PAGE * PAGE
    part[FREE:page_of(FREE) + PAGE] = bytes(page_of(FREE) + PAGE - FREE)
    for _, at, was, _ in places:
        part[at:at + len(was)] = was
    hashes = page_hashes(part)
    for name, at, was, now in places:
        page = page_of(at)
        if len(was) != len(now) or page_of(at + len(was) - 1) != page:
            sys.exit(f'{name}: does not fit')
        if hashlib.sha256(part[page:page + PAGE]).digest() != hashes[page // PAGE]:
            sys.exit(f'{name}: this bluetoothd is not the one of build {BUILD}; '
                     'the places have to be found again')

    array = lambda b: '{' + ', '.join(f'0x{x:02x}' for x in b) + '}'
    lines = ["// made by places.py from this Mac's bluetoothd; do not publish",
             'struct Place {', '\tconst char *name;',
             '\tuint32_t page, context, contextLength, at, length;',
             '\tconst uint8_t *was, *now;', '};']
    table = []
    for name, at, was, now in places:
        page = page_of(at)
        lo, hi = max(page, at - 48), min(page + PAGE, at + len(was) + 48)
        lines += [f'static const uint8_t {name}Was[] = {array(part[lo:hi])};',
                  f'static const uint8_t {name}Now[] = {array(now)};']
        table.append(f'\t{{"{name}", 0x{offset + page:x}, {lo - page}, {hi - lo}, {at - page}, '
                     f'{len(now)}, {name}Was, {name}Now}},')
    lines += ['static const Place places[] = {', *table, '};',
              f'enum {{ addressAt = {address - page_of(FREE)}, partOffset = {offset} }};',
              f'enum {{ entryAt = {SEND_COMMAND} }};']
    out.mkdir(parents=True, exist_ok=True)
    (out / 'places.h').write_text('\n'.join(lines) + '\n')
    pages = sorted({page_of(at) for _, at, _, _ in places} | set(FIXUP_PAGES))
    (out / 'pages.h').write_text('static const uint32_t pages[] = {' +
                                 ', '.join(map(hex, pages)) + '};\n')
    (out / 'bluetoothd.x86_64').write_bytes(part)
    print(f'{len(places)} places, as Apple signed them')


main()
