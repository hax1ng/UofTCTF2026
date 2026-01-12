#!/usr/bin/env sage
"""
Search for the ratio t = k_0/k_1 directly.

From the algebra:
- t = k_0/k_1 = (s_1 - x*r_1)/(s_0 - x*r_0)
- x = (s_1 - t*s_0)/(r_1 - t*r_0)
- k_0 = z*(r_1 - t*r_0)/(s_0*r_1 - s_1*r_0)

The EC constraint: k_0 * G must have x-coordinate r_0.
This gives us a way to verify t!
"""

from hashlib import sha256

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

def long_to_bytes(n, length=None):
    if length is None:
        length = (n.bit_length() + 7) // 8 if n > 0 else 1
    return n.to_bytes(length, 'big')

exec(open('data.py').read())

# Setup curve
K = GF(p)
a_curve = K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
b_curve = K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
E = EllipticCurve(K, (a_curve, b_curve))
G = E(Gx, Gy)
Q = E(Qx, Qy)
E.set_order(n * 0x1)
Zn = Integers(n)

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

print("=== Searching for ratio t = k_0/k_1 ===")

r0, s0 = signatures[0]
r1, s1 = signatures[1]

# Key formula:
# k_0 = z*(r_1 - t*r_0)/(s_0*r_1 - s_1*r_0) mod n
# EC constraint: (k_0 * G).x = r_0

denom = (s0*r1 - s1*r0) % n
print(f"s_0*r_1 - s_1*r_0 = {denom}")

if denom == 0:
    print("Denominator is zero! Special case.")
else:
    denom_inv = pow(int(denom), -1, n)
    print(f"Denominator inverse exists")

# Search for small t
print("\nSearching small positive t...")
for t in range(1, 100000):
    if t % 10000 == 0:
        print(f"  Checked {t}...")

    # Compute k_0 from t
    numer = (z * (r1 - t*r0)) % n
    k0_candidate = (numer * denom_inv) % n

    if k0_candidate == 0:
        continue

    # Check EC constraint
    k0_G = int(k0_candidate) * G
    if int(k0_G[0]) == r0:
        print(f"\n*** FOUND t = {t} ***")
        print(f"k_0 = {k0_candidate}")

        # Compute x
        x_numer = (s1 - t*s0) % n
        x_denom = (r1 - t*r0) % n
        if x_denom != 0:
            x = (x_numer * pow(int(x_denom), -1, n)) % n
            print(f"x = {x}")
            print(f"Verify x*G == Q: {int(x)*G == Q}")
        break
else:
    print("No small positive t found")

# Search for small negative t (t = n - small)
print("\nSearching small negative t...")
for small in range(1, 100000):
    if small % 10000 == 0:
        print(f"  Checked {small}...")

    t = (n - small) % n

    numer = (z * (r1 - t*r0)) % n
    k0_candidate = (numer * denom_inv) % n

    if k0_candidate == 0:
        continue

    k0_G = int(k0_candidate) * G
    if int(k0_G[0]) == r0:
        print(f"\n*** FOUND t = n - {small} ***")
        print(f"k_0 = {k0_candidate}")

        x_numer = (s1 - t*s0) % n
        x_denom = (r1 - t*r0) % n
        if x_denom != 0:
            x = (x_numer * pow(int(x_denom), -1, n)) % n
            print(f"x = {x}")
            print(f"Verify x*G == Q: {int(x)*G == Q}")
        break
else:
    print("No small negative t found")

# Search for small rational t = a/b
print("\nSearching small rational t = a/b...")
found = False
for a in range(1, 200):
    if found:
        break
    for b in range(1, 200):
        if a == b:
            continue
        t = (a * pow(b, -1, n)) % n

        numer = (z * (r1 - t*r0)) % n
        k0_candidate = (numer * denom_inv) % n

        if k0_candidate == 0:
            continue

        k0_G = int(k0_candidate) * G
        if int(k0_G[0]) == r0:
            print(f"\n*** FOUND t = {a}/{b} ***")
            print(f"k_0 = {k0_candidate}")

            x_numer = (s1 - t*s0) % n
            x_denom = (r1 - t*r0) % n
            if x_denom != 0:
                x = (x_numer * pow(int(x_denom), -1, n)) % n
                print(f"x = {x}")
                print(f"Verify x*G == Q: {int(x)*G == Q}")
            found = True
            break

if not found:
    print("No small rational t found")

print("\n=== Summary ===")
print("If t is not small, the ratio k_0/k_1 is essentially random.")
print("This means the counter cnt_0 is random and brute force won't work.")
print("There must be a different attack vector...")
