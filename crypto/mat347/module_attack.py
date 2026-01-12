#!/usr/bin/env python3
"""
Module-based attack: Search for small linear relations among P_i points

From buggy ECDSA: P_i = s_i*G - r_i*Q = (z/k_i)*G

If a*P_0 + b*P_1 = O for small a, b, then:
a*(z/k_0) + b*(z/k_1) = 0 (mod n)
=> k_1/k_0 = -a/b

This gives us the ratio t = k_1/k_0, from which we can compute x.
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

def point_neg(P):
    if P is None: return None
    return (P[0], (-P[1]) % p)

def point_mul(k, P):
    if k < 0:
        return point_mul(-k, point_neg(P))
    R = None
    while k > 0:
        if k & 1: R = point_add(R, P)
        P = point_add(P, P)
        k >>= 1
    return R

G = (Gx, Gy)

# Load data
import data
Qx, Qy = data.Qx, data.Qy
Q = (Qx, Qy)
signatures = data.signatures
z_a = data.z
c_a = data.c
ct_hex = data.ct_hex

print("[*] Computing P_i = s_i*G - r_i*Q for first few signatures...")

# Compute P_i = s_i*G - r_i*Q
P_list = []
for i, (r, s) in enumerate(signatures[:5]):
    sG = point_mul(s, G)
    rQ = point_mul(r, Q)
    P_i = point_add(sG, point_neg(rQ))
    P_list.append(P_i)
    if i < 3:
        print(f"P_{i} = ({P_i[0]}, {P_i[1]})")

# Compute Z = z*G
Z = point_mul(z_a, G)
print(f"Z = z*G = ({Z[0]}, {Z[1]})")

# Search for small (a, b) such that a*P_0 + b*P_1 = O
# This means k_1/k_0 = -a/b
print("\n[*] Searching for small linear relations...")

# Precompute multiples of P_0 and P_1 for faster search
print("[*] Precomputing multiples...")
P0_mult = {0: None}  # 0*P_0 = O
P1_mult = {0: None}

# We'll search in range [-B, B] for both a and b
B = 1000

# Compute a*P_0 for a in [-B, B]
curr = None
for a in range(1, B+1):
    curr = point_add(curr, P_list[0])
    P0_mult[a] = curr
    P0_mult[-a] = point_neg(curr)

# Compute b*P_1 for b in [-B, B]
curr = None
for b in range(1, B+1):
    curr = point_add(curr, P_list[1])
    P1_mult[b] = curr
    P1_mult[-b] = point_neg(curr)

print(f"[*] Precomputed multiples up to {B}")

# Now search for a*P_0 + b*P_1 = O
# i.e., a*P_0 = -b*P_1
print("\n[*] Searching for a*P_0 + b*P_1 = O...")

# Create lookup table for P_1 multiples
P1_lookup = {}
for b, point in P1_mult.items():
    if point is not None:
        P1_lookup[point] = b

# Check if -a*P_0 is in P1_lookup (meaning a*P_0 = b*P_1 for some b)
found = False
for a in range(-B, B+1):
    if a == 0:
        continue
    aP0 = P0_mult[a]
    if aP0 is None:
        continue

    # Check if aP0 = b*P_1 for some b
    if aP0 in P1_lookup:
        b = P1_lookup[aP0]
        print(f"[+] Found: {a}*P_0 = {b}*P_1")
        print(f"    => k_1/k_0 = {a}/{b}")

        # Compute t = k_1/k_0 = a/b (mod n)
        t = (a * modinv(b, n)) % n
        print(f"    => t = {t}")

        # Compute x = (s_0 - t*s_1)/(r_0 - t*r_1)
        r0, s0 = signatures[0]
        r1, s1 = signatures[1]
        num = (s0 - t * s1) % n
        den = (r0 - t * r1) % n
        x = (num * modinv(den, n)) % n
        print(f"    => x = {x}")

        # Verify x*G = Q
        xG = point_mul(x, G)
        if xG == Q:
            print("[+] VERIFIED: x*G = Q")
            found = True

            # Decrypt the flag
            print("\n[*] Decrypting...")
            # k_0 = z/(s_0 - x*r_0)
            k0 = (z_a * modinv((s0 - x * r0) % n, n)) % n
            print(f"k_0 = {k0}")

            # k_exchange = h(str(cnt_0 + 50*c))
            # But we need cnt_0. From k_0 = h(str(cnt_0)), we can't directly get cnt_0
            # However, the exchange position depends on how many operations before it
            # Let's try: if we did 50 signs then exchange, k_ex uses cnt_0 + 50*c

            # Actually, let's check if k_0 matches any small counter
            print("\n[*] Checking if k_0 matches small counter...")
            for cnt in range(1000000):
                if h(str(cnt)) == k0:
                    print(f"[+] Found cnt_0 = {cnt}")
                    # k_exchange for 50 signatures: k_ex = h(str(cnt + 50*c_a))
                    k_ex = h(str((cnt + 50 * c_a) % (2**256)))
                    print(f"k_exchange = {k_ex}")

                    # Decrypt
                    kQ = point_mul(k_ex, Q)
                    key = long_to_bytes(kQ[0] % (2**128), 16)
                    iv = long_to_bytes(kQ[0] >> 128, 16)
                    ct = bytes.fromhex(ct_hex)
                    cipher = AES.new(key, AES.MODE_CBC, iv)
                    try:
                        flag = unpad(cipher.decrypt(ct), 16)
                        print(f"[+] FLAG: {flag.decode()}")
                    except:
                        print("[-] Decryption failed, trying different k_exchange offset...")
                    break
            break
        else:
            print("[-] Verification failed, this isn't the correct ratio")

if not found:
    print("[-] No small linear relation found")

    # Also try searching for a*P_0 + b*P_1 = Z (instead of O)
    print("\n[*] Searching for a*P_0 + b*P_1 = Z...")

    Z_lookup = {}
    Z_lookup[Z] = (0, 0)  # a=0, b=0 gives 0*P_0 + 0*P_1 = O ≠ Z

    # We want a*P_0 + b*P_1 = Z
    # So a*P_0 = Z - b*P_1

    # Compute Z - b*P_1 for all b
    for b in range(-B, B+1):
        bP1 = P1_mult[b]
        target = point_add(Z, point_neg(bP1))
        if target in P0_mult.values():
            for a, pt in P0_mult.items():
                if pt == target:
                    print(f"[+] Found: {a}*P_0 + {b}*P_1 = Z")
                    print(f"    => a/k_0 + b/k_1 = 1")
                    break

print("\n[*] Done")
