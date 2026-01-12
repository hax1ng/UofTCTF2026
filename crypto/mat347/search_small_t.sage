#!/usr/bin/env sage
"""
Search for small t_0 values that satisfy t_0 * P_0 = P_1.

If t_0 is small (challenge designer's choice), we can find it by enumeration.
"""

from hashlib import sha256

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

def long_to_bytes(n, length=None):
    if length is None:
        length = (n.bit_length() + 7) // 8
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

# Compute P_0 and P_1
r0, s0 = signatures[0]
r1, s1 = signatures[1]

P0 = int(s0) * G - int(r0) * Q
P1 = int(s1) * G - int(r1) * Q

print(f"P0 = {P0}")
print(f"P1 = {P1}")

print("\n=== Searching for small t_0 ===")

# Search positive small values
print("Searching positive small t_0...")
for t0 in range(1, 1000000):
    if t0 % 100000 == 0:
        print(f"  Checked {t0}...")
    if t0 * P0 == P1:
        print(f"*** FOUND t_0 = {t0} ***")
        break
else:
    print("No positive small t_0 found")

# Search negative small values (i.e., n - small)
print("\nSearching negative small t_0 (n - small)...")
for i in range(1, 1000000):
    t0 = n - i
    if i % 100000 == 0:
        print(f"  Checked {i}...")
    if t0 * P0 == P1:
        print(f"*** FOUND t_0 = n - {i} = {t0} ***")
        break
else:
    print("No negative small t_0 found")

# Also try small fractions like t_0 = a/b for small a, b
print("\nSearching small rational t_0 = a/b...")
found = False
for a in range(1, 1000):
    if found:
        break
    for b in range(1, 1000):
        if gcd(a, b) > 1:
            continue
        t0 = (a * pow(b, -1, n)) % n
        if t0 * P0 == P1:
            print(f"*** FOUND t_0 = {a}/{b} = {t0} ***")
            found = True
            break
if not found:
    print("No small rational t_0 found")

print("\n=== Checking special values ===")

# Check if t_0 might be related to the hash values
z_val = h("a")
c_val = 1 + z_val

special_values = [
    z_val % n,
    c_val % n,
    pow(z_val, -1, n),
    pow(c_val, -1, n),
    (z_val * pow(c_val, -1, n)) % n,
    (c_val * pow(z_val, -1, n)) % n,
    1,
    n - 1,
    2,
    n - 2,
]

for i, t0_test in enumerate(special_values):
    if t0_test * P0 == P1:
        print(f"*** FOUND t_0 at special value index {i} ***")
        print(f"t_0 = {t0_test}")
        break
else:
    print("No special value worked")

print("\n=== Summary ===")
print("If t_0 is not small, we need a different approach.")
print("The 'modules' hint might refer to lattice reduction or another technique.")
