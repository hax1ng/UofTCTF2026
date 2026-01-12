#!/usr/bin/env python3
"""
Small Ratio Attack on Buggy ECDSA

Buggy formula: s = z/k + x*r (mod n)
This gives: (s - x*r) * k = z

For two signatures:
(s_0 - x*r_0) / (s_1 - x*r_1) = k_1 / k_0 = t

If we guess t, we can solve for x:
x = (s_0 - t*s_1) / (r_0 - t*r_1) (mod n)

Then verify: x*G = Q
"""
import data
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
Q = (data.Qx, data.Qy)
signatures = data.signatures
z = data.z
c = data.c
ct = bytes.fromhex(data.ct_hex)

r0, s0 = signatures[0]
r1, s1 = signatures[1]

print(f"[*] Signature 0: r={r0}, s={s0}")
print(f"[*] Signature 1: r={r1}, s={s1}")
print(f"[*] Public key Q: {Q}")

def try_ratio(t):
    """Try ratio t = k_1/k_0 and see if it gives valid x"""
    # x = (s_0 - t*s_1) / (r_0 - t*r_1) (mod n)
    numerator = (s0 - t * s1) % n
    denominator = (r0 - t * r1) % n

    if denominator == 0:
        return None

    x_candidate = (numerator * modinv(denominator, n)) % n

    # Verify: x*G = Q
    xG = point_mul(x_candidate, G)
    if xG == Q:
        return x_candidate
    return None

print("\n[*] Searching for small positive ratios t = k_1/k_0...")
for t in range(1, 100000):
    if t % 10000 == 0:
        print(f"  Checked t up to {t}...")
    x = try_ratio(t)
    if x:
        print(f"[+] FOUND! t = {t}, x = {x}")
        break
else:
    print("[-] Not found with small positive t")

print("\n[*] Searching for small negative ratios (t near n)...")
for delta in range(1, 100000):
    t = n - delta
    if delta % 10000 == 0:
        print(f"  Checked delta up to {delta}...")
    x = try_ratio(t)
    if x:
        print(f"[+] FOUND! t = n - {delta}, x = {x}")
        break
else:
    print("[-] Not found with small negative t")

print("\n[*] Searching for small rational ratios t = a/b...")
for a in range(1, 500):
    for b in range(1, 500):
        if a == b:
            continue
        t = (a * modinv(b, n)) % n
        x = try_ratio(t)
        if x:
            print(f"[+] FOUND! t = {a}/{b}, x = {x}")
            # Now decrypt the flag
            print("\n[*] Recovering k_0 and decrypting...")
            # k_0 = z / (s_0 - x*r_0)
            k0 = (z * modinv((s0 - x * r0) % n, n)) % n
            print(f"[*] k_0 = {k0}")

            # k_exchange = SHA256(str(cnt_0 + 50*c))
            # But we need cnt_0. From k_0 = SHA256(str(cnt_0)), we can't directly get cnt_0
            # However, we can compute k_exchange * Q = k_exchange * x * G
            # We need k_exchange

            # Actually, the exchange happens after 50 signatures
            # cnt_exchange = cnt_0 + 50*c
            # But we don't know cnt_0...

            # Wait, but we know x now! Let's try to find k_exchange differently
            # k_exchange * Q is what we need for decryption
            # k_exchange * Q = k_exchange * (x * G) = x * (k_exchange * G)

            # Hmm, we still need k_exchange. Let me think...
            # Actually, for the collected data, we used sign first then exchange
            # So k_exchange = SHA256(str(cnt_0 + 50*c))

            # But we found x! Let's try using x directly
            print(f"\n[*] Found private key x = {x}")

            # We can verify k values
            for i in range(3):
                r_i, s_i = signatures[i]
                k_i = (z * modinv((s_i - x * r_i) % n, n)) % n
                print(f"[*] k_{i} = {k_i}")

            break
    else:
        continue
    break
else:
    print("[-] Not found with small rational t = a/b")

print("\n[*] Done with ratio search")
