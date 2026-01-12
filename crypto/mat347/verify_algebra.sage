#!/usr/bin/env sage
"""
Verify algebraic relationships in buggy ECDSA and look for attack vectors.
"""
from sage.all import *

# Load data
exec(open("data.py").read())

# Setup curve
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
K = GF(p)
a = K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
b = K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
E = EllipticCurve(K, (a, b))
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
E.set_order(n)
G = E(Gx, Gy)
Q = E(Qx, Qy)
Zn = Zmod(n)

print("=== Verify Setup ===")
print(f"Q on curve: {Q in E}")
print(f"n*G = O: {n*G == E(0)}")

# Compute P_i = s_i*G - r_i*Q for all signatures
# For buggy ECDSA: P_i should equal (z/k_i)*G
print("\n=== Computing P_i = s_i*G - r_i*Q ===")
P_list = []
for i, (r_i, s_i) in enumerate(signatures[:10]):
    P_i = Integer(s_i)*G - Integer(r_i)*Q
    P_list.append(P_i)
    if i < 3:
        print(f"P_{i} = {P_i.xy()}")

# Check if all P_i are scalar multiples of each other (they should be, since they're all multiples of G)
# Compute ratios: P_0/P_1 in the group sense
print("\n=== Checking linear relationships ===")
# If P_i = d_i*G, then d_0*P_1 = d_0*d_1*G = d_1*P_0
# Equivalently: d_0*P_1 - d_1*P_0 = O

# Let's compute P_0 + P_1 and see
print(f"P_0 + P_1 = {(P_list[0] + P_list[1]).xy()}")

# Check cross-ratio structure
# For P_i = (z/k_i)*G, we have:
# k_i * P_i = z * G
zG = Integer(z) * G
print(f"\nz*G = {zG.xy()}")

# For buggy ECDSA: k*(s - x*r) = z
# So if we have the right x: k = z/(s - x*r)
# And (z/(s-x*r)) * G should have x-coordinate r

# Let's verify this holds for some test private key
print("\n=== Simulating with known x ===")
import random
x_test = random.randint(1, n-1)
Q_test = x_test * G
print(f"Test Q: {Q_test.xy()}")

# Generate buggy signatures
k_test = random.randint(1, n-1)
r_test = Integer((k_test * G).xy()[0])
s_test = (Zn(k_test)^(-1) * z + x_test * r_test) % n  # Buggy formula
print(f"Buggy sig: r={r_test}, s={s_test}")

# Verify recovery
k_recovered = z * Zn(s_test - x_test * r_test)^(-1)
print(f"k_test = {k_test}")
print(f"k_recovered = {k_recovered}")
print(f"Match: {k_test == Integer(k_recovered)}")

# Check P = s*G - r*Q = (z/k)*G
P_test = Integer(s_test)*G - Integer(r_test)*Q_test
d_test = Zn(z) * Zn(k_test)^(-1)
print(f"\nP_test = s*G - r*Q: {P_test.xy()}")
print(f"(z/k)*G: {(Integer(d_test)*G).xy()}")
print(f"Match: {P_test == Integer(d_test)*G}")

# Now let's look at the actual challenge data
print("\n=== Analyzing challenge signatures ===")

# The key insight: s_i - x*r_i = z/k_i
# So for any two signatures:
# (s_i - x*r_i)/(s_j - x*r_j) = k_j/k_i

# This is a Mobius transformation in x!
# f(x) = (s_i - x*r_i)/(s_j - x*r_j)

# For three signatures, we can eliminate x:
# Let y_i = s_i - x*r_i
# y_0*r_1 = s_0*r_1 - x*r_0*r_1
# y_1*r_0 = s_1*r_0 - x*r_1*r_0
# So: y_0*r_1 - y_1*r_0 = s_0*r_1 - s_1*r_0 (x cancels!)

# Define: A_{ij} = s_i*r_j - s_j*r_i = y_i*r_j - y_j*r_i
# This is x-independent!
print("Computing cross-products A_{ij} = s_i*r_j - s_j*r_i ...")

r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

A01 = Zn(s0)*Zn(r1) - Zn(s1)*Zn(r0)
A02 = Zn(s0)*Zn(r2) - Zn(s2)*Zn(r0)
A12 = Zn(s1)*Zn(r2) - Zn(s2)*Zn(r1)

print(f"A01 = {A01}")
print(f"A02 = {A02}")
print(f"A12 = {A12}")

# Note: y_i*r_j - y_j*r_i = A_{ij} and y_i = z/k_i
# So: (z/k_i)*r_j - (z/k_j)*r_i = A_{ij}
# z*(r_j/k_i - r_i/k_j) = A_{ij}
# z*(r_j*k_j - r_i*k_i)/(k_i*k_j) = A_{ij}

# Define B_{ij} = r_j*k_j - r_i*k_i
# Then A_{ij} = z*B_{ij}/(k_i*k_j)
# So B_{ij} = A_{ij}*k_i*k_j/z

print("\n=== EC Point Relationships ===")
# For P_i = (z/k_i)*G:
# k_i * P_i = z * G
# So: k_i is the discrete log of z*G with respect to P_i

# If we could find even one k_i, we'd solve the challenge!
# The question is: does the structure of k_i values help?

# k_i = SHA256(str(cnt_0 + i*c))
# These are essentially random unless we can guess cnt_0

# Let's check: are there any special relationships between P_i values?
print("\nChecking if P_i are multiples of each other...")

# If P_0 = a*P_1 for some small a, then d_0 = a*d_1
# z/k_0 = a * z/k_1
# k_1 = a * k_0

# For SHA256 hashes, this is extremely unlikely for small a
# But let's check a few small values anyway

for a in range(1, 20):
    if a * P_list[1] == P_list[0]:
        print(f"FOUND: P_0 = {a} * P_1 !")
        break
else:
    print("P_0 is not a small multiple of P_1")

# Check if any sum equals zero (collinear points)
print("\nChecking if P_0 + P_1 + P_2 = c*G for small c...")
P_sum = P_list[0] + P_list[1] + P_list[2]
print(f"P_0 + P_1 + P_2 = {P_sum.xy()}")

# Check discrete log of this sum (probably infeasible for P-256, but worth noting)

print("\n=== Summary ===")
print("Key relationships for buggy ECDSA:")
print("1. s = k^(-1)*z + x*r (buggy formula)")
print("2. k = z/(s - x*r)")
print("3. P = s*G - r*Q = (z/k)*G")
print("4. Cross-product A_{ij} = s_i*r_j - s_j*r_i is x-independent")
print("\nThe challenge: find x or any k_i to recover the flag")
