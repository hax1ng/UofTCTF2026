#!/usr/bin/env python3
"""
Targeted brute force: We can verify k values without knowing x!

For signature i: P_i = s_i*G - r_i*Q = (z_i/k_i)*G
So d_i = z_i/k_i should satisfy: d_i*G = P_i

If we guess cnt_0, we can compute k_i and verify this condition.
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import sys

# P-256 parameters
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
a_curve = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
b_curve = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def modinv(a, m):
    return pow(a, -1, m)

# EC operations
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

def point_neg(P):
    if P is None: return None
    return (P[0], (-P[1]) % p)

G = (Gx, Gy)

# Load data
import data
Qx = data.Qx
Qy = data.Qy
Q = (Qx, Qy)
signatures = data.signatures
z = data.z
c = data.c
ct = bytes.fromhex(data.ct_hex)

print(f"[*] Loaded {len(signatures)} signatures")
print(f"[*] z = {z}")
print(f"[*] c = {c}")

# Compute P_0 = s_0*G - r_0*Q
r0, s0 = signatures[0]
s0G = point_mul(s0, G)
r0Q = point_mul(r0, Q)
P0 = point_add(s0G, point_neg(r0Q))
print(f"[*] P_0 = {P0}")

# To verify a candidate cnt_0:
# k_0 = SHA256(str(cnt_0))
# d_0 = z / k_0 mod n
# Check if d_0 * G == P_0

def verify_counter(cnt_0, verbose=False):
    """Check if cnt_0 produces consistent k values"""
    for i, (r_i, s_i) in enumerate(signatures[:5]):  # Check first few
        # Counter for signature i (all same message "a")
        cnt_i = (cnt_0 + i * c) % (2**256)
        k_i = h(str(cnt_i))

        # Expected: k_i * G has x-coordinate r_i
        kiG = point_mul(k_i % n, G)
        if kiG is None or kiG[0] != r_i:
            if verbose and i == 0:
                print(f"  cnt={cnt_0}: k_0*G.x = {kiG[0] if kiG else 'inf'} != r_0 = {r_i}")
            return False

    return True

# Brute force search
print("[*] Starting brute force search...")

# Try small values
for cnt_0 in range(10**6):
    if cnt_0 % 100000 == 0:
        print(f"[*] Checking cnt_0 = {cnt_0}...")
    if verify_counter(cnt_0):
        print(f"[+] FOUND! cnt_0 = {cnt_0}")
        break
else:
    print("[-] Not found in range 0 to 10^6")

# Try values near 2^256
print("[*] Trying values near 2^256...")
for offset in range(10**5):
    cnt_0 = (2**256 - offset) % (2**256)
    if verify_counter(cnt_0):
        print(f"[+] FOUND! cnt_0 = {cnt_0}")
        break

# Try values near n
print("[*] Trying values near n...")
for offset in range(10**5):
    cnt_0 = (n - offset) % (2**256)
    if verify_counter(cnt_0):
        print(f"[+] FOUND! cnt_0 = {cnt_0}")
        break

# Try values near c (in case of wraparound pattern)
print("[*] Trying values near c...")
for offset in range(-10**5, 10**5):
    cnt_0 = (c + offset) % (2**256)
    if verify_counter(cnt_0):
        print(f"[+] FOUND! cnt_0 = {cnt_0}")
        break

print("[*] Done with targeted search")
