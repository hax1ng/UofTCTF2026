#!/usr/bin/env sage
"""
Lattice attack on buggy ECDSA.

Bug: s = k^(-1)*z + x*r  (instead of s = k^(-1)*(z+x*r))

From buggy formula: k = z/(s - x*r)

Key insight: The "modules" hint suggests using lattice/Z-module techniques.

Let me reformulate the problem:
- From s_i = k_i^(-1)*z + x*r_i, we get k_i*(s_i - x*r_i) = z
- This gives: k_i*s_i - k_i*x*r_i = z
- Define: a_i = k_i*s_i - z = k_i*x*r_i
- So: a_i = x*(k_i*r_i)

Since x*G = Q, we have x = ECDLP(Q,G).

The relationship between consecutive k values through the Mobius transformation:
t_i = k_i/k_{i+1} = (s_{i+1} - x*r_{i+1})/(s_i - x*r_i)

Cross-multiplying:
t_i*(s_i - x*r_i) = s_{i+1} - x*r_{i+1}
t_i*s_i - t_i*x*r_i = s_{i+1} - x*r_{i+1}
t_i*s_i - s_{i+1} = x*(t_i*r_i - r_{i+1})
x = (t_i*s_i - s_{i+1})/(t_i*r_i - r_{i+1})

For consistent x across all pairs:
(t_0*s_0 - s_1)/(t_0*r_0 - r_1) = (t_1*s_1 - s_2)/(t_1*r_1 - r_2) = ... = x

This gives us constraint equations relating consecutive t_i values.

Let me try a different formulation: setting up a system of polynomial equations
and using Groebner bases or resultants.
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

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

print(f"Loaded {len(signatures)} signatures")
print(f"z = {z}")
print(f"c = {c}")

# Method 1: Try to express x directly from the algebraic relationships
# From (t_0*s_0 - s_1)*(t_1*r_1 - r_2) = (t_1*s_1 - s_2)*(t_0*r_0 - r_1)

# Expand and collect terms in t_0, t_1
# This gives: A*t_0*t_1 + B*t_0 + C*t_1 + D = 0

# From n signatures, we get n-2 such constraint equations

print("\n=== Setting up polynomial system ===")

# Work in polynomial ring over Z_n
Zn = Integers(n)
R.<X> = PolynomialRing(Zn)  # X represents the unknown x

# For each signature pair, express the constraint
# k_i = z/(s_i - x*r_i) must be consistent

# From consecutive signatures: k_i/k_{i+1} = (s_{i+1} - x*r_{i+1})/(s_i - x*r_i)

# Let's compute the resultant of the polynomial system
print("Computing constraint polynomials...")

# For signatures 0,1,2: consistency requires
# (s_1 - x*r_1)/(s_0 - x*r_0) * (s_2 - x*r_2)/(s_1 - x*r_1) = k_0/k_2
# This gives: (s_2 - x*r_2)/(s_0 - x*r_0) = k_0/k_2

# But we don't know k values directly...

# Let's try a different approach: use the EC point constraint
# t_0 * P1 = P2 where P1 = s_0*G - r_0*Q, P2 = s_1*G - r_1*Q

r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

P1 = int(s0) * G - int(r0) * Q
P2 = int(s1) * G - int(r1) * Q
P3 = int(s2) * G - int(r2) * Q

print(f"P1 = s_0*G - r_0*Q: {P1}")
print(f"P2 = s_1*G - r_1*Q: {P2}")
print(f"P3 = s_2*G - r_2*Q: {P3}")

# Check: t_0 * P1 = P2 and t_1 * P2 = P3
# So: t_0 * t_1 * P1 = P3
# Combined: we need ECDLP of P3 w.r.t. P1

# Method 2: Try to use the structure of the Mobius transformation
print("\n=== Mobius transformation analysis ===")

# Build the Mobius matrices
def mobius_matrix(r_i, s_i, r_j, s_j, n):
    """
    Return matrix M such that t = (a*u + b)/(c*u + d) where:
    t = (s_j - x*r_j)/(s_i - x*r_i) and u is related to x
    """
    # Actually, t_i = (s_{i+1} - x*r_{i+1})/(s_i - x*r_i)
    # This is a Mobius transformation in x, not a composition.
    #
    # Let's use: t = (s_j - x*r_j)/(s_i - x*r_i) = (-r_j*x + s_j)/(-r_i*x + s_i)
    # In Mobius form: (a*x + b)/(c*x + d) with a=-r_j, b=s_j, c=-r_i, d=s_i
    return matrix(Zn, [[-r_j, s_j], [-r_i, s_i]])

# The transformation from t_0 to t_1 involves the Mobius structure
# But more importantly, the EC constraint relates t_0 directly

# Method 3: Direct polynomial approach
print("\n=== Direct polynomial method ===")

# From k_i = z/(s_i - x*r_i) and the EC constraint (k_i*G).x = r_i
# We can derive that for the correct x, (z/(s_i - x*r_i))*G has x-coord r_i

# Let's define f_i(x) = (z*G) / (s_i - x*r_i) as a point
# The x-coordinate of this point should be r_i

# For small number of unknowns, we can try to solve numerically
# But x is 256 bits, so direct search is infeasible

# Method 4: Use the multilinear structure
print("\n=== Multilinear structure ===")

# The constraint equations form a system of bilinear equations
# A*t_i*t_{i+1} + B*t_i + C*t_{i+1} + D = 0

# Let's compute these explicitly
constraints = []
for i in range(len(signatures) - 2):
    r_i, s_i = signatures[i]
    r_i1, s_i1 = signatures[i+1]
    r_i2, s_i2 = signatures[i+2]

    # From consistency of x:
    # (t_i*s_i - s_{i+1})/(t_i*r_i - r_{i+1}) = (t_{i+1}*s_{i+1} - s_{i+2})/(t_{i+1}*r_{i+1} - r_{i+2})

    # Cross multiply and collect:
    # (t_i*s_i - s_{i+1})*(t_{i+1}*r_{i+1} - r_{i+2}) = (t_{i+1}*s_{i+1} - s_{i+2})*(t_i*r_i - r_{i+1})

    # Expand:
    # t_i*t_{i+1}*s_i*r_{i+1} - t_i*s_i*r_{i+2} - t_{i+1}*s_{i+1}*r_{i+1} + s_{i+1}*r_{i+2}
    # = t_i*t_{i+1}*s_{i+1}*r_i - t_{i+1}*s_{i+1}*r_{i+1} - t_i*s_{i+2}*r_i + s_{i+2}*r_{i+1}

    # Collect terms:
    A = (s_i*r_i1 - s_i1*r_i) % n  # coefficient of t_i*t_{i+1}
    B = (s_i2*r_i - s_i*r_i2) % n  # coefficient of t_i
    C = 0  # coefficient of t_{i+1} cancels out!
    D = (s_i1*r_i2 - s_i2*r_i1) % n  # constant term

    constraints.append((A, B, D))

print(f"Generated {len(constraints)} constraint equations")
print(f"First constraint: A={constraints[0][0]}, B={constraints[0][1]}, D={constraints[0][2]}")

# The constraint is: A*t_i*t_{i+1} + B*t_i + D = 0
# => t_{i+1} = (-B*t_i - D) / (A*t_i) = -B/A - D/(A*t_i)

# This is an iteration: given t_0, we can compute t_1, t_2, ...

# Method 5: Check the EC point structure
print("\n=== EC point structure ===")

# P_i = s_i*G - r_i*Q
# The equation t_0 * P1 = P2 is ECDLP.

# But maybe P1 and P2 have a special relationship?
# Let's check if they lie on a line through the origin, or have some symmetry.

print(f"P1 order: {P1.order()}")
print(f"P2 order: {P2.order()}")
print(f"P1 + P2: {P1 + P2}")
print(f"P1 - P2: {P1 - P2}")

# Check if P1 and P2 are multiples of some common point
# (This would mean they're in the same small subgroup, but n is prime)

# The Weil pairing might reveal structure
# e(P1, Q) and e(P2, Q) would be related by t_0 if t_0*P1 = P2
# But for self-pairing this is trivial.

# Method 6: Use the full algebraic structure
print("\n=== Full algebraic analysis ===")

# The key equation: x = (t_0*s_0 - s_1)/(t_0*r_0 - r_1)
# And: x*G = Q

# Let's express everything in terms of t_0:
# x(t_0) = (t_0*s_0 - s_1)/(t_0*r_0 - r_1)
# x(t_0)*G = Q

# This gives: ((t_0*s_0 - s_1)/(t_0*r_0 - r_1))*G = Q
# => (t_0*s_0 - s_1)*G = (t_0*r_0 - r_1)*Q
# => t_0*(s_0*G - r_0*Q) = s_1*G - r_1*Q
# => t_0*P1 = P2 (our ECDLP)

# The ECDLP is: find t_0 such that t_0*P1 = P2
# On P-256 with prime order, this is hard.

# UNLESS the Mobius constraints give us additional structure!

# Let me check: for the correct t_0, we can compute t_1 from the constraint
# t_1 = (-B_0*t_0 - D_0) / (A_0*t_0)

A0, B0, D0 = constraints[0]
print(f"\nConstraint 0: {A0}*t_0*t_1 + {B0}*t_0 + {D0} = 0")
print(f"=> t_1 = (-{B0}*t_0 - {D0}) / ({A0}*t_0)")

# Similarly, t_1*P2 = P3 should hold
print(f"\nConsistency check: t_1*P2 should equal P3")

# If we knew t_0, we could verify:
# 1. Compute t_1 from constraint
# 2. Check t_1*P2 = P3

# This is a CLOSURE constraint on the Mobius chain!

# The closure constraint is: starting from P1 and iterating:
# P2 = t_0*P1
# P3 = t_1*P2 = t_1*t_0*P1
# P4 = t_2*P3 = t_2*t_1*t_0*P1
# ...
# P_{m} = (t_{m-1}*...*t_0)*P1

# If we could express this product in closed form...

# The product t_0*t_1*...*t_{m-1} relates to k_0/k_m via:
# k_0/k_1 * k_1/k_2 * ... * k_{m-1}/k_m = k_0/k_m

# So: t_0*t_1*...*t_{m-1} = k_0/k_m
# And: P_{m+1} = (k_0/k_m)*P1

# But we don't know k_0 or k_m individually.

# Method 7: Polynomial resultant
print("\n=== Resultant computation ===")

# Set up polynomials in t_0
# From P2 = t_0*P1, we get a polynomial equation in t_0 (via ECDLP structure)
# But ECDLP doesn't give us a polynomial directly...

# Instead, let's use the Mobius chain to express everything in terms of t_0
# t_1(t_0) = (- B_0*t_0 - D_0) / (A_0*t_0)
# t_2(t_0) = function of t_1 = function of t_0
# etc.

# The constraint t_1*P2 = P3 becomes a polynomial in t_0

# Let's compute P3 - t_1(t_0)*P2 = O (point at infinity)
# This is an EC equation that should determine t_0

# Actually, this is just equivalent to saying the Mobius iteration is consistent
# with the EC point relationships. Which we already know holds for the correct t_0.

# The problem is we have ONE equation (ECDLP) in ONE unknown (t_0), but it's hard.

print("\n=== Summary ===")
print("The 'modules' hint suggests a lattice/algebraic structure approach.")
print("The constraint t_0*P1 = P2 is ECDLP on P-256.")
print("Need to find a way to reduce this to a solvable problem.")
print("\nPossible approaches:")
print("1. Use the Mobius chain structure to create a lattice problem")
print("2. Use the fact that k_i = h(str(cnt + i*c)) for specific hash relationships")
print("3. Exploit some algebraic property of the composed Mobius matrices")
