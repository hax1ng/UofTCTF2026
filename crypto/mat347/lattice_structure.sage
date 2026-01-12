#!/usr/bin/env sage
"""
Deep analysis of the lattice structure in buggy ECDSA.

Key insight: From the buggy formula s = k^(-1)*z + x*r, we get:
  k*(s - x*r) = z
  k = z/(s - x*r)

For the CORRECT x, all k_i computed this way must satisfy:
  k_i * G = R_i (where R_i.x = r_i)

The "modules" hint suggests finding x via lattice methods.

Let's set up the system:
  For signature i: k_i = z/(s_i - x*r_i)
  EC constraint: k_i * G has x-coordinate r_i

We can parameterize everything by x and check consistency.
"""

from hashlib import sha256

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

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

print("=== Deep Lattice Structure Analysis ===")
print(f"Curve order n = {n}")
print(f"n bits = {n.bit_length()}")

# Get signatures
r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

print(f"\nSignature 0: r={r0}, s={s0}")
print(f"Signature 1: r={r1}, s={s1}")

# Key algebraic relationship:
# From x = (s_i*k_i - z)/(r_i*k_i) for all i, we have:
# x * r_i * k_i = s_i * k_i - z
# x * r_i * k_i - s_i * k_i = -z
# k_i * (x * r_i - s_i) = -z
# k_i = -z / (x * r_i - s_i) = z / (s_i - x * r_i)

# For TWO signatures:
# k_0 / k_1 = (s_1 - x*r_1) / (s_0 - x*r_0) = t

# Let's think about this as a POLYNOMIAL in x.
# k_0 = z / (s_0 - x*r_0)
# k_1 = z / (s_1 - x*r_1)

# The EC constraint is: (k_i * G).x = r_i
# This is NOT a polynomial equation in x!

# BUT - what if we think about the RESULTANT?
# We have: k_i * (s_i - x * r_i) = z  [algebraic]
# And: (k_i * G).x = r_i  [EC constraint]

# For the EC constraint, k_i = ECDLP(R_i, G) where R_i is the point with x-coord r_i.
# This is a FIXED value (up to sign choice of R_i).

# So k_i is essentially determined by r_i alone!
# Let k_i = ECDLP(R_i, G) for the correct sign of R_i.

# Then: z / (s_i - x * r_i) = k_i
#       z = k_i * (s_i - x * r_i)
#       z = k_i * s_i - k_i * x * r_i
#       x = (k_i * s_i - z) / (k_i * r_i)

# This expresses x in terms of k_i. But we don't know k_i!

# However, for MULTIPLE signatures, we can set up a SYSTEM:
# x = (k_0 * s_0 - z) / (k_0 * r_0)
# x = (k_1 * s_1 - z) / (k_1 * r_1)
# ...

# These all equal the same x. Cross-multiplying:
# (k_0 * s_0 - z) * k_1 * r_1 = (k_1 * s_1 - z) * k_0 * r_0

# Expanding:
# k_0 * s_0 * k_1 * r_1 - z * k_1 * r_1 = k_1 * s_1 * k_0 * r_0 - z * k_0 * r_0
# k_0 * k_1 * (s_0 * r_1 - s_1 * r_0) = z * (k_1 * r_1 - k_0 * r_0)

# Let D = s_0 * r_1 - s_1 * r_0 (known).
# k_0 * k_1 * D = z * k_1 * r_1 - z * k_0 * r_0

print("\n=== Setting up algebraic system ===")
D = (s0 * r1 - s1 * r0) % n
print(f"D = s_0*r_1 - s_1*r_0 = {D}")

# From the equation: k_0 * k_1 * D = z * (k_1 * r_1 - k_0 * r_0)
# This is ONE equation in TWO unknowns (k_0, k_1).

# We need another equation. The EC constraints give:
# k_0 * G = R_0  =>  k_0 = ECDLP(R_0, G)
# k_1 * G = R_1  =>  k_1 = ECDLP(R_1, G)

# If we knew these ECDLPs, we'd be done. But ECDLP is hard.

# ALTERNATIVE: What if we use the fact that k_i are RELATED through the counter?
# k_0 = h(str(cnt))
# k_1 = h(str(cnt + c))
# ...

# The relationship k_i = h(str(cnt + i*c)) involves SHA256.
# There's NO algebraic relationship between hash values.

# BUT - the ECDLPs k_0 = ECDLP(R_0, G) and k_1 = ECDLP(R_1, G) are FIXED.
# If we could find the relationship between them, we might make progress.

# Let's define:
# P_0 = s_0 * G - r_0 * Q = (s_0 - r_0 * x) * G
# P_1 = s_1 * G - r_1 * Q = (s_1 - r_1 * x) * G

# From k_i = z / (s_i - x * r_i):
# k_i * (s_i - x * r_i) = z
# s_i - x * r_i = z / k_i

# So: P_i = (z / k_i) * G

# This means k_i * P_i = z * G for all i!

print("\n=== Computing P_i = s_i*G - r_i*Q ===")
P0 = int(s0) * G - int(r0) * Q
P1 = int(s1) * G - int(r1) * Q
P2 = int(s2) * G - int(r2) * Q

print(f"P_0 = {P0}")
print(f"P_1 = {P1}")
print(f"P_2 = {P2}")

# Check: If our theory is correct, then k_i * P_i = z * G
# But we don't know k_i.

# The key relationship is: k_0 * P_0 = k_1 * P_1 = k_2 * P_2 = z * G
# So: ECDLP(P_0, P_1) = k_0 / k_1

zG = int(z) * G
print(f"\nz*G = {zG}")

# Let's verify the structure with the R points
print("\n=== Finding R points ===")
def find_R(r_val):
    y_sq = K(r_val)^3 + a_curve*K(r_val) + b_curve
    if y_sq.is_square():
        y = y_sq.sqrt()
        return E(r_val, y), E(r_val, -y)
    return None, None

R0_pos, R0_neg = find_R(r0)
R1_pos, R1_neg = find_R(r1)

print(f"R_0 (pos): {R0_pos}")
print(f"R_1 (pos): {R1_pos}")

# For the correct sign choices, we have:
# B_i = (s_i*R_i - z*G) / r_i = k_i * Q

# Let's compute B_i for both signs
print("\n=== Computing B_i = (s_i*R_i - z*G) / r_i ===")
for sign0, R0 in enumerate([R0_pos, R0_neg]):
    for sign1, R1 in enumerate([R1_pos, R1_neg]):
        B0 = int(pow(int(r0), -1, n)) * (int(s0) * R0 - int(z) * G)
        B1 = int(pow(int(r1), -1, n)) * (int(s1) * R1 - int(z) * G)

        print(f"\nSigns ({sign0}, {sign1}):")
        print(f"  B_0 = {B0}")
        print(f"  B_1 = {B1}")

        # For correct signs: B_0 = k_0 * Q and B_1 = k_1 * Q
        # So B_0 / B_1 = k_0 / k_1 (in ECDLP sense)

        # Check if B_0 and B_1 are consistent (both multiples of Q)
        # We can't directly verify this, but we can check if
        # ECDLP(B_0, Q) and ECDLP(B_1, Q) satisfy the signature equations.

        # Actually, if B_i = k_i * Q, then:
        # ECDLP(B_i, Q) = k_i
        # And we need k_i * G to have x-coordinate r_i.

        # This is circular without knowing k_i.

print("\n=== CONCLUSION ===")
print("The algebraic structure reduces to ECDLP on P-256.")
print("Without additional structure, we need to brute-force the counter.")
print("The 'modules' hint might refer to a different attack.")

# Let's try ONE more thing: check if x might be special
print("\n=== Checking for special x values ===")

# Check if x = z (a common CTF trick)
print(f"Checking x = z: {int(z)*G == Q}")

# Check if x = c
print(f"Checking x = c: {int(c)*G == Q}")

# Check if x = n - z
print(f"Checking x = n-z: {int(n-z)*G == Q}")

# Check if x = n - c
print(f"Checking x = n-c: {int(n-c)*G == Q}")

# Check if x = z * c
print(f"Checking x = z*c mod n: {int((z*c)%n)*G == Q}")

# Check if x = z/c or c/z
print(f"Checking x = z/c: {int((z*pow(int(c),-1,n))%n)*G == Q}")
print(f"Checking x = c/z: {int((c*pow(int(z),-1,n))%n)*G == Q}")
