#!/usr/bin/env python3
"""
Check if there's a simple relationship between P_i points.
P_i = s_i*G - r_i*Q = (z/k_i)*G

If t * P_1 = P_0 for small t, then t = k_1/k_0.
"""
import data

# P-256 parameters
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
a_curve = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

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

def point_neg(P):
    if P is None: return None
    return (P[0], (-P[1]) % p)

G = (Gx, Gy)
Q = (data.Qx, data.Qy)
signatures = data.signatures

# Compute P_i = s_i*G - r_i*Q for first few signatures
print("[*] Computing P points...")
P_list = []
for i, (r, s) in enumerate(signatures[:5]):
    sG = point_mul(s, G)
    rQ = point_mul(r, Q)
    P_i = point_add(sG, point_neg(rQ))
    P_list.append(P_i)
    print(f"P_{i} = {P_i}")

# Check if there's a small scalar t such that t * P_1 = P_0
# This would mean k_1/k_0 = t
print("\n[*] Checking for small scalar relationships...")

def check_scalar(t, P, target):
    """Check if t * P = target"""
    tP = point_mul(t % n, P)
    return tP == target

# Check t * P_1 = P_0 for small positive t
print("[*] Checking t * P_1 = P_0 for small t...")
for t in range(1, 10000):
    if check_scalar(t, P_list[1], P_list[0]):
        print(f"[+] FOUND: {t} * P_1 = P_0")
        break
    if t % 1000 == 0:
        print(f"  Checked up to t={t}")

# Check for small negative t (t near n)
print("[*] Checking (n-t) * P_1 = P_0 for small t...")
for t in range(1, 10000):
    if check_scalar(n - t, P_list[1], P_list[0]):
        print(f"[+] FOUND: {n-t} * P_1 = P_0")
        break

# Check if P_0 + P_1 has a simple relationship with G or Q
print("\n[*] Checking P_0 + P_1...")
P_sum = point_add(P_list[0], P_list[1])
print(f"P_0 + P_1 = {P_sum}")

# Check if P_sum is a small multiple of G
print("[*] Checking if P_0 + P_1 = t*G for small t...")
for t in range(1, 1000):
    if point_mul(t, G) == P_sum:
        print(f"[+] FOUND: P_0 + P_1 = {t}*G")
        break

# Check sum of all P
print("\n[*] Computing sum of first 5 P points...")
P_total = None
for P in P_list:
    P_total = point_add(P_total, P)
print(f"Sum of P_0..P_4 = {P_total}")

# Maybe there's a relationship using z*G
z = data.z
zG = point_mul(z, G)
print(f"\n[*] z*G = {zG}")

# k_i * P_i = z * G for all i
# So if we find k_i, we can verify
# k_i such that k_i * P_i = z*G
# This is DL_{P_i}(z*G)

print("\n[*] Checking if z*G is a small multiple of P_0...")
for t in range(1, 10000):
    if point_mul(t, P_list[0]) == zG:
        print(f"[+] FOUND: k_0 = {t} (since k_0 * P_0 = z*G)")
        break
    if t % 1000 == 0:
        print(f"  Checked up to t={t}")

print("\n[*] Done checking relationships")
