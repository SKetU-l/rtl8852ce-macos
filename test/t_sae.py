#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""t_sae.py WIFITEST FIRMWARE: works out the SAE exchanges that src/wlan/sae.c made (wifitest saedump) once more from the text of IEEE 802.11-2020 12.4 and RFC 5869, with Python's integers, and compares:
password element, commits, KCK, PMK, PMKID and both confirms. Independent of sae.c and BearSSL."""
import sys, subprocess, hmac, hashlib

P = 2**256 - 2**224 + 2**192 + 2**96 - 1
A = P - 3
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
H = lambda k, m: hmac.new(k, m, hashlib.sha256).digest()
b32 = lambda x: x.to_bytes(32, "big")
num = lambda b: int.from_bytes(b, "big")


def add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    if p[0] == q[0]:
        if (p[1] + q[1]) % P == 0:
            return None
        l = (3 * p[0] * p[0] + A) * pow(2 * p[1], -1, P) % P
    else:
        l = (q[1] - p[1]) * pow(q[0] - p[0], -1, P) % P
    x = (l * l - p[0] - q[0]) % P
    return x, (l * (p[0] - x) - p[1]) % P


def mul(k, p):
    r = None
    while k:
        if k & 1:
            r = add(r, p)
        p = add(p, p)
        k >>= 1
    return r


f = lambda x: (x**3 + A * x + B) % P
square = lambda v: pow(v, (P - 1) // 2, P) in (0, 1)
root = lambda v: pow(v, (P + 1) // 4, P)


def kdf(key, label, ctx, bits):
    o = b""
    i = 1
    while len(o) * 8 < bits:
        o += H(key, i.to_bytes(2, "little") + label + ctx + bits.to_bytes(2, "little"))
        i += 1
    return o[: bits // 8]


def expand(prk, info, n):
    o = t = b""
    i = 1
    while len(o) < n:
        t = H(prk, t + info + bytes([i]))
        o += t
        i += 1
    return o[:n]


def sswu(u):
    z = P - 10
    m = (z * z * pow(u, 4, P) + z * u * u) % P
    t = pow(m, P - 2, P)
    x1 = B * pow(z * A, -1, P) % P if m == 0 else (-B) * pow(A, -1, P) * (1 + t) % P
    g = f(x1)
    x = x1 if square(g) else z * u * u * x1 % P
    y = root(f(x))
    return x, y if (y ^ u) & 1 == 0 else P - y


def pecking(pw, a, b):
    k = max(a, b) + min(a, b)
    for c in range(1, 256):
        s = H(k, pw + bytes([c]))
        x = num(kdf(s, b"SAE Hunting and Pecking", b32(P), 256))
        if x < P and square(f(x)):
            y = root(f(x))
            return x, y if (y ^ s[31]) & 1 == 0 else P - y


def h2e(ssid, pw, a, b):
    s = H(ssid, pw)
    pt = add(
        sswu(num(expand(s, b"SAE Hash to Element u1 P1", 48)) % P),
        sswu(num(expand(s, b"SAE Hash to Element u2 P2", 48)) % P),
    )
    return mul(num(H(bytes(32), max(a, b) + min(a, b))) % (N - 1) + 1, pt)


out = subprocess.run(
    [sys.argv[1], sys.argv[2], "saedump"], capture_output=True, text=True, stdin=subprocess.DEVNULL
).stdout
n = bad = 0
for l in out.split("\n"):
    if not l.startswith("SAE "):
        continue
    d = dict(x.split("=") for x in l.split()[1:])
    g = lambda k: bytes.fromhex(d[k])
    a, b, pw = g("a"), g("b"), g("pw")
    n += 1
    pwe = h2e(g("ssid"), pw, a, b) if d["h2e"] == "1" else pecking(pw, a, b)
    ca, cb = g("ca"), g("cb")
    sa, sb = num(ca[2:34]), num(cb[2:34])
    ea, eb = (num(ca[34:66]), num(ca[66:98])), (num(cb[34:66]), num(cb[66:98]))
    ra = num(g("ra"))
    e = mul((sa - ra) % N, pwe)
    ok = ea == (e[0], P - e[1]) and ca[:2] == b"\x13\0"
    k = mul(ra, add(mul(sb, pwe), eb))
    keys = kdf(H(bytes(32), b32(k[0])), b"SAE KCK and PMK", b32((sa + sb) % N), 512)
    ok &= keys[:32] == g("kck") and keys[32:] == g("pmk") and b32((sa + sb) % N)[:16] == g("pmkid")
    xa, xb = g("xa"), g("xb")
    ok &= xa[2:] == H(keys[:32], xa[:2] + ca[2:98] + cb[2:98]) and xb[2:] == H(
        keys[:32], xb[:2] + cb[2:98] + ca[2:98]
    )
    if not ok:
        bad += 1
        print("FAILED", l)
print(f"SAE worked out again with Python: {n} exchanges, {bad} failed")
sys.exit(bad != 0 or n < 20)
