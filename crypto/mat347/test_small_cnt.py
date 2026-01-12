#!/usr/bin/env python3
"""
Test if cnt_0 is a small value by computing expected k ratios
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long

# P-256 parameters
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
a_curve = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def modinv(a, m):
    return pow(a, -1, m)

def point_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0: return None
        lam = (3 * x1 * x1 + a_curve) * modinv(2 * y1, p) % p
    else:
        lam = (y2 - y1) * modinv(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def point_mul(k, P):
    R = None
    while k > 0:
        if k & 1: R = point_add(R, P)
        P = point_add(P, P)
        k >>= 1
    return R

G = (Gx, Gy)

# Load data from data.py
import data
Qx, Qy = data.Qx, data.Qy
Q = (Qx, Qy)
signatures = data.signatures
z_a = data.z
c_a = data.c  # 1 + h("a")

r0, s0 = signatures[0]
r1, s1 = signatures[1]

print(f"[*] Testing if cnt_0 is small...")
print(f"[*] Q = ({Qx}, {Qy})")
print(f"[*] z_a = {z_a}")
print(f"[*] c_a = {c_a}")

def compute_x_from_t(t, r0, s0, r1, s1):
    """Given t = k_1/k_0, compute x"""
    num = (s0 - t * s1) % n
    den = (r0 - t * r1) % n
    if den == 0:
        return None
    return (num * modinv(den, n)) % n

def verify_x(x):
    """Check if x*G == Q"""
    xG = point_mul(x, G)
    return xG == Q

# For cnt_0, the k values are:
# k_0 = h(str(cnt_0))
# k_1 = h(str(cnt_0 + c_a))

# Test small cnt_0 values
print("\n[*] Testing small cnt_0 values...")
for cnt_0 in range(10000):
    if cnt_0 % 1000 == 0:
        print(f"  Testing cnt_0 = {cnt_0}...")

    k0_test = h(str(cnt_0))
    k1_test = h(str(cnt_0 + c_a))

    # Compute ratio t = k_1/k_0
    t = (k1_test * modinv(k0_test, n)) % n

    # Compute x from this ratio
    x = compute_x_from_t(t, r0, s0, r1, s1)

    if x and verify_x(x):
        print(f"[+] FOUND! cnt_0 = {cnt_0}")
        print(f"[+] k_0 = {k0_test}")
        print(f"[+] k_1 = {k1_test}")
        print(f"[+] x = {x}")
        break
else:
    print("[-] cnt_0 not found in small range")

# Also test negative small values (cnt_0 close to 2^256)
print("\n[*] Testing cnt_0 close to 2^256...")
mod = 2**256
for delta in range(10000):
    cnt_0 = (mod - delta) % mod
    if delta % 1000 == 0:
        print(f"  Testing cnt_0 = 2^256 - {delta}...")

    k0_test = h(str(cnt_0))
    k1_test = h(str((cnt_0 + c_a) % mod))

    t = (k1_test * modinv(k0_test, n)) % n
    x = compute_x_from_t(t, r0, s0, r1, s1)

    if x and verify_x(x):
        print(f"[+] FOUND! cnt_0 = 2^256 - {delta} = {cnt_0}")
        print(f"[+] x = {x}")
        break
else:
    print("[-] cnt_0 not found near 2^256")

# Test cnt_0 = c_a, 2*c_a, etc.
print("\n[*] Testing cnt_0 = k*c_a for small k...")
for k in range(-100, 101):
    if k == 0:
        continue
    cnt_0 = (k * c_a) % mod

    k0_test = h(str(cnt_0))
    k1_test = h(str((cnt_0 + c_a) % mod))

    t = (k1_test * modinv(k0_test, n)) % n
    x = compute_x_from_t(t, r0, s0, r1, s1)

    if x and verify_x(x):
        print(f"[+] FOUND! cnt_0 = {k}*c_a")
        print(f"[+] x = {x}")
        break
else:
    print("[-] cnt_0 not found as multiple of c_a")

print("\n[*] Done testing")
