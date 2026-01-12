#!/usr/bin/env python3
"""
Fast test for cnt_0 - check algebraic consistency without EC operations
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long

n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
mod = 2**256

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def modinv(a, m):
    return pow(a, -1, m)

# Load data
import data
signatures = data.signatures
z_a = data.z
c_a = data.c

r0, s0 = signatures[0]
r1, s1 = signatures[1]

print(f"[*] z_a = {z_a}")
print(f"[*] c_a = {c_a}")
print(f"[*] sig_0: r={r0}, s={s0}")
print(f"[*] sig_1: r={r1}, s={s1}")

def compute_x_from_t(t, r0, s0, r1, s1):
    """Given t = k_1/k_0, compute x"""
    num = (s0 - t * s1) % n
    den = (r0 - t * r1) % n
    if den == 0:
        return None
    return (num * modinv(den, n)) % n

def check_consistency(x, k0, k1, r0, s0, r1, s1, z):
    """Check if this x, k0, k1 are consistent with signatures"""
    # From buggy ECDSA: k*(s - x*r) = z
    check0 = (k0 * ((s0 - x * r0) % n)) % n
    check1 = (k1 * ((s1 - x * r1) % n)) % n
    return check0 == z and check1 == z

# Test small cnt_0
print("\n[*] Testing small cnt_0...")
found = False
for cnt_0 in range(1000000):
    if cnt_0 % 100000 == 0:
        print(f"  cnt_0 = {cnt_0}...")

    k0_test = h(str(cnt_0))
    k1_test = h(str((cnt_0 + c_a) % mod))

    t = (k1_test * modinv(k0_test, n)) % n
    x = compute_x_from_t(t, r0, s0, r1, s1)

    if x and check_consistency(x, k0_test, k1_test, r0, s0, r1, s1, z_a):
        print(f"[+] ALGEBRAICALLY CONSISTENT! cnt_0 = {cnt_0}")
        print(f"[+] k_0 = {k0_test}")
        print(f"[+] k_1 = {k1_test}")
        print(f"[+] x = {x}")
        found = True
        break

if not found:
    print("[-] Not found in range [0, 1000000)")

# Test near 2^256
print("\n[*] Testing cnt_0 near 2^256...")
for delta in range(100000):
    cnt_0 = (mod - delta) % mod
    if delta % 10000 == 0:
        print(f"  delta = {delta}...")

    k0_test = h(str(cnt_0))
    k1_test = h(str((cnt_0 + c_a) % mod))

    t = (k1_test * modinv(k0_test, n)) % n
    x = compute_x_from_t(t, r0, s0, r1, s1)

    if x and check_consistency(x, k0_test, k1_test, r0, s0, r1, s1, z_a):
        print(f"[+] ALGEBRAICALLY CONSISTENT! cnt_0 = 2^256 - {delta}")
        print(f"[+] x = {x}")
        found = True
        break

if not found:
    print("[-] Not found near 2^256")

# Test near n (the curve order)
print("\n[*] Testing cnt_0 near n...")
for offset in range(-1000, 1001):
    cnt_0 = (n + offset) % mod

    k0_test = h(str(cnt_0))
    k1_test = h(str((cnt_0 + c_a) % mod))

    t = (k1_test * modinv(k0_test, n)) % n
    x = compute_x_from_t(t, r0, s0, r1, s1)

    if x and check_consistency(x, k0_test, k1_test, r0, s0, r1, s1, z_a):
        print(f"[+] ALGEBRAICALLY CONSISTENT! cnt_0 = n + {offset}")
        print(f"[+] x = {x}")
        found = True
        break

if not found:
    print("[-] Not found near n")

print("\n[*] Done")
