#!/usr/bin/env python3
"""
Test if counter wraparound creates known k values

Hypothesis: cnt_0 = 2^256 - c creates k_1 = h("0")
Or similar special values that we can test.
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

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

G = (Gx, Gy)
mod = 2**256

# Load data
import data
Qx, Qy = data.Qx, data.Qy
signatures = data.signatures
z_a = data.z
c_a = data.c
ct_hex = data.ct_hex

print(f"[*] z_a = {z_a}")
print(f"[*] c_a = {c_a}")

# Compute h("0"), h("1"), etc.
print("\n[*] Known hash values:")
for i in range(10):
    print(f"  h(\"{i}\") = {h(str(i))}")

# Check if any signature has k = h(str(i)) for small i
print("\n[*] Checking if any signature uses k = h(str(small))...")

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

# For a signature (r, s) with message "a" (z = z_a):
# r = (k*G).x
# s = z/k + x*r (buggy formula)
# So: k*G has x-coordinate = r

# Check if k_i = h(str(j)) for small j produces r_i
print("\n[*] Testing if r_i = (h(str(j))*G).x for small j...")

for sig_idx, (r_target, s) in enumerate(signatures[:5]):
    print(f"\n[*] Signature {sig_idx}: r = {r_target}")

    for j in range(1000):
        k_test = h(str(j))
        # Compute (k_test * G).x
        kG = point_mul(k_test, G)
        if kG[0] == r_target:
            print(f"[+] FOUND! sig_{sig_idx} uses k = h(\"{j}\") = {k_test}")

            # Compute x from this k
            # s = z/k + x*r => x = (s - z/k) / r
            x = ((s - z_a * modinv(k_test, n)) * modinv(r_target, n)) % n
            print(f"    x = {x}")

            # Verify: x*G should equal Q
            xG = point_mul(x, (Gx, Gy))
            Q = (Qx, Qy)
            if xG == Q:
                print(f"[+] VERIFIED: x*G = Q")
            else:
                print(f"[-] Verification failed")
            break
    else:
        # Check larger j values (wraparound scenarios)
        special_vals = [
            c_a - 1,  # If cnt_0 = 0, then after first sig, cnt = c_a, so second sig uses h(str(c_a))
            2 * c_a,
            mod - 1,  # 2^256 - 1
            mod - c_a,  # If cnt_0 = 2^256 - c_a, first sig uses h(str(2^256-c_a))
            n,  # curve order
            n - 1,
        ]
        for special in special_vals:
            k_test = h(str(special % mod))
            kG = point_mul(k_test, G)
            if kG[0] == r_target:
                print(f"[+] FOUND! sig_{sig_idx} uses k = h(str({special % mod}))")
                break

print("\n[*] Done")
