#!/usr/bin/env sage
"""
Verify our approach using EC operations.
If cnt=0, check if the derived x matches Q = x*G.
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

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

print("=== EC Verification ===")
print(f"G = {G}")
print(f"Q = {Q}")
print(f"n = {n}")
print(f"z = {z}")
print(f"c = {c}")

# Compute P_i = s_i*G - r_i*Q for first few signatures
# P_i should equal (z/k_i)*G if our theory is correct
print("\n=== Computing P_i points ===")
P_points = []
for i in range(5):
    r_i, s_i = signatures[i]
    P_i = int(s_i) * G - int(r_i) * Q
    P_points.append(P_i)
    print(f"P_{i} = {P_i}")

# Check if k_0 * P_0 = z * G for various cnt guesses
print("\n=== Testing cnt = 0 ===")
cnt = 0
k0 = h(str(cnt))
k1 = h(str(cnt + c))

# For cnt=0, check: k_0 * P_0 = z * G
zG = int(z) * G
k0_P0 = int(k0) * P_points[0]
print(f"k_0 = {k0}")
print(f"z*G = {zG}")
print(f"k_0*P_0 = {k0_P0}")
print(f"Match: {k0_P0 == zG}")

if k0_P0 == zG:
    print("*** cnt = 0 works! ***")
else:
    print("cnt = 0 doesn't work")

# Try a few more values
print("\n=== Testing other cnt values ===")
for test_cnt in [1, 2, 10, 100, 1000, 2**32, 2**64]:
    k0_test = h(str(test_cnt))
    k0_P0_test = int(k0_test) * P_points[0]
    if k0_P0_test == zG:
        print(f"*** cnt = {test_cnt} works! ***")
        break
else:
    print("None of the simple cnt values work")

# Let's compute x directly from sig 0 assuming cnt=0
# x = (s_0*k_0 - z) / (r_0*k_0) mod n
print("\n=== Computing x from cnt=0 ===")
r0, s0 = signatures[0]
k0 = h(str(0))

numerator = (s0 * k0 - z) % n
denominator = (k0 * r0) % n
x_test = (numerator * pow(int(denominator), -1, n)) % n
print(f"x_test = {x_test}")

# Verify x_test * G = Q
x_test_G = int(x_test) * G
print(f"x_test * G = {x_test_G}")
print(f"Q = {Q}")
print(f"Match: {x_test_G == Q}")

# What if we use the R point directly?
# R_0 = k_0 * G, so R_0.x = r_0
print("\n=== Finding R_0 ===")
y_sq = K(r0)^3 + a_curve*K(r0) + b_curve
if y_sq.is_square():
    y = y_sq.sqrt()
    R0_pos = E(r0, y)
    R0_neg = E(r0, -y)
    print(f"R_0 (pos y) = {R0_pos}")
    print(f"R_0 (neg y) = {R0_neg}")

    # Check if k_0 * G = R_0 for cnt=0
    k0_G = int(k0) * G
    print(f"\nFor cnt=0, k_0*G = {k0_G}")
    print(f"(k_0*G).x = {k0_G[0]}")
    print(f"r_0 = {r0}")
    print(f"x-coords match: {int(k0_G[0]) == r0}")
else:
    print("No point with x-coord r_0")

# Try to find the correct cnt by EC verification
print("\n=== Searching cnt via EC verification ===")
print("Checking if k_cnt * G has x-coordinate r_0...")

# This is equivalent to ECDLP, but let's try small values
for test_cnt in range(1000000):
    if test_cnt % 100000 == 0:
        print(f"  Checked {test_cnt}...")
    k_test = h(str(test_cnt))
    k_test_G = int(k_test) * G
    if int(k_test_G[0]) == r0:
        print(f"*** FOUND cnt = {test_cnt} ***")
        print(f"k = {k_test}")

        # Compute x
        x_found = (s0 * k_test - z) * pow(int(k_test * r0), -1, n) % n
        print(f"x = {x_found}")
        print(f"Verify x*G == Q: {int(x_found)*G == Q}")
        break
else:
    print("cnt not found in [0, 1000000)")
