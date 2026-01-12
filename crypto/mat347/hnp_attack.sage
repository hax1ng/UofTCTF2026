#!/usr/bin/env sage
"""
Hidden Number Problem (HNP) approach to the buggy ECDSA.

The buggy formula is: s = k^(-1)*z + x*r

Rearranging:
s*k = z + x*r*k
s*k - x*r*k = z
k*(s - x*r) = z
k = z/(s - x*r)

Key observation: If we multiply both sides of the original formula by k:
k*s = z + x*r*k
k*s - z = x*r*k
k*(s - x*r) = z (same thing)

But here's another form:
s = z/k + x*r
s - x*r = z/k

So the nonce k = z/(s - x*r).

Now, the HNP-style formulation:
For signature i, we have: k_i = z/(s_i - x*r_i)

This means: k_i * (s_i - x*r_i) = z
=> k_i * s_i = z + k_i * x * r_i
=> k_i * s_i ≡ z + k_i * x * r_i (mod n)

Let's think about this as a system of equations.
Define u_i = k_i * s_i and v_i = k_i * r_i.

Then: u_i = z + x * v_i (mod n)
=> u_i - x * v_i = z (mod n)

This is LINEAR in x, with coefficients u_i and v_i depending on unknown k_i.

The key insight: we can ELIMINATE x by taking differences!

u_i - x * v_i = z
u_j - x * v_j = z

Subtracting: (u_i - u_j) = x * (v_i - v_j)
=> x = (u_i - u_j) / (v_i - v_j)
=> x = (k_i * s_i - k_j * s_j) / (k_i * r_i - k_j * r_j)

This is the same formula we had before, just expressed differently.

But wait! Let me think about the HNP structure more carefully.

In the standard HNP attack on ECDSA with biased nonces:
- We have signatures where k_i has some bits leaked/biased
- We set up a lattice to find the unknown bits

Here, k_i = h(str(cnt + i*c)) for some unknown cnt.
The nonces are NOT biased in the traditional sense.

However, all k_i are determined by a SINGLE unknown cnt.

This is a different structure! Let me exploit it.

For the correct cnt, we have:
k_0 = h(str(cnt+1))
k_1 = h(str(cnt+1+c))
...

And the signature equations:
k_i * (s_i - x*r_i) = z for all i

If we knew cnt, we could compute all k_i and then solve for x:
x = (k_i * s_i - z) / (k_i * r_i)

But cnt is 256-bit, so brute force is infeasible.

NEW APPROACH: Use the structure of the Mobius matrices!

The Mobius transformation t_i = k_i/k_{i+1} satisfies:
t_i = (s_{i+1} - x*r_{i+1})/(s_i - x*r_i)

And we have 48 constraint equations relating consecutive t_i values:
A_i * t_i * t_{i+1} + B_i * t_i + D_i = 0

These form a MODULE over Z_n! (Not a free module, but a quotient module defined by the constraints.)

The "modules" hint might refer to this algebraic structure.

Let me compute the kernel of the constraint system.
"""

from hashlib import sha256
import itertools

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

Zn = Integers(n)

# Compute all P_i = s_i*G - r_i*Q
P_points = []
for r_i, s_i in signatures:
    P_i = int(s_i) * G - int(r_i) * Q
    P_points.append(P_i)

print(f"Computed {len(P_points)} P points")

# The constraint t_i * P_i = P_{i+1} should hold for all i
# This means ECDLP(P_{i+1}, P_i) = t_i

# But wait! Let me check if all P points are distinct and non-zero
for i, P in enumerate(P_points[:5]):
    print(f"P_{i} = {P}")
    print(f"  order = {P.order()}")

# The EC point addition: P_0 + P_1 + ... + P_{m-1}
P_sum = sum(P_points)
print(f"\nSum of all P points: {P_sum}")

# Check if there's any special structure
# For example, if the sum is kG or kQ for some known k

# Actually, let me compute this differently
# Sum(P_i) = Sum(s_i*G - r_i*Q) = Sum(s_i)*G - Sum(r_i)*Q

S_sum = sum(s_i for r_i, s_i in signatures) % n
R_sum = sum(r_i for r_i, s_i in signatures) % n

print(f"Sum of s_i: {S_sum}")
print(f"Sum of r_i: {R_sum}")

# Verify: Sum(P_i) = S_sum*G - R_sum*Q
P_sum_check = int(S_sum) * G - int(R_sum) * Q
print(f"Computed sum: {P_sum_check}")
print(f"Equal: {P_sum == P_sum_check}")

# The sum is just a linear combination of G and Q
# This doesn't immediately help...

# NEW IDEA: Use the product structure
# If t_i = k_i/k_{i+1}, then:
# t_0 * t_1 * ... * t_{m-2} = k_0/k_{m-1}

# This product can be computed from the signatures using the constraint equations
# But we still need ECDLP to find t_0

# Let me try a different approach: Groebner basis for the polynomial system

print("\n=== Groebner basis approach ===")

# Set up polynomial ring in x (the private key)
R.<X> = PolynomialRing(Zn)

# For each pair of signatures, we can write a polynomial equation
# From k_i/k_{i+1} = (s_{i+1} - X*r_{i+1})/(s_i - X*r_i)

# But this involves ratios, not polynomials directly.

# Let me linearize using the constraint equations.
# The constraint A*t_i*t_{i+1} + B*t_i + D = 0 is polynomial in t_i, t_{i+1}

# The full system has 48 equations in 49 unknowns (t_0, ..., t_{48})
# Plus the EC constraints t_i * P_i = P_{i+1}

# The EC constraints are NOT polynomial (they're discrete log)

# So the system is: 48 polynomial equations + 49 ECDLP constraints

# This is still hard unless there's special structure...

print("\n=== Checking for special structure ===")

# Let me compute the composed Mobius matrix M
# M = M_0 * M_1 * ... * M_{47}
# where M_i relates (t_i, 1) to (t_{i+1}, 1) via the constraint

M = matrix(Zn, [[1, 0], [0, 1]])  # Identity

constraints = []
for i in range(len(signatures) - 2):
    r_i, s_i = signatures[i]
    r_i1, s_i1 = signatures[i+1]
    r_i2, s_i2 = signatures[i+2]

    A = (s_i*r_i1 - s_i1*r_i) % n
    B = (s_i2*r_i - s_i*r_i2) % n
    D = (s_i1*r_i2 - s_i2*r_i1) % n

    constraints.append((A, B, D))

    # The Mobius transformation: t_{i+1} = (-B*t_i - D) / (A*t_i)
    # In matrix form: [t_{i+1}, 1] ~ [A*t_i, 1] * [[0, -D], [1, -B]] ... actually this is getting confusing

# Let me redo the matrix formulation more carefully
# From A*t_i*t_{i+1} + B*t_i + D = 0:
# t_{i+1} = (-B*t_i - D) / (A*t_i) = (-B - D/t_i) / A

# This is NOT a linear fractional transformation in t_i!
# It's more like t_{i+1} = f(t_i) where f is a rational function.

# Let me parameterize differently.
# Let u_i = 1/t_i. Then: t_i = 1/u_i
# t_{i+1} = (-B/u_i - D) / (A/u_i) = (-B - D*u_i) / A

# So: t_{i+1} = (-B - D*u_i) / A
# And: u_{i+1} = 1/t_{i+1} = A / (-B - D*u_i)

# This IS a Mobius transformation in u_i!
# u_{i+1} = (A*1 + 0*u_i) / (-B - D*u_i) = (A + 0*u_i) / (-D*u_i - B)

# Matrix form: [[A, 0], [-D, -B]]

print("Computing composed Mobius matrix...")

M = matrix(Zn, [[1, 0], [0, 1]])
for i, (A, B, D) in enumerate(constraints):
    # u_{i+1} = A / (-B - D*u_i)
    # In matrix form: [u_{i+1}, 1] ~ [[A, 0], [-D, -B]] * [1, u_i]^T ...

    # Actually, let me think about this more carefully.
    # The Mobius transformation u' = (a*u + b)/(c*u + d) corresponds to matrix [[a,b],[c,d]]

    # From u_{i+1} = A / (-B - D*u_i) = (A*1 + 0) / (-D*u_i + (-B))
    # We have: a=A, b=0, c=-D, d=-B... but this is applied to (1, u_i)?

    # Let me just compute the iteration directly.
    # Given u_0, we can compute u_1, u_2, ... using the recurrence.

    pass

# Let me try a numerical approach instead: pick a random t_0 and see what happens
print("\nNumerical test with random t_0...")

import random
t_test = Zn.random_element()
print(f"Test t_0 = {t_test}")

t_chain = [t_test]
for A, B, D in constraints[:5]:
    t_prev = t_chain[-1]
    if A * t_prev == 0:
        print("  Division by zero!")
        break
    t_next = Zn((-B * t_prev - D) / (A * t_prev))
    t_chain.append(t_next)
    print(f"  t_{len(t_chain)-1} = {t_next}")

# For the correct t_0, all t_i should be consistent with the EC constraint
# t_i * P_i = P_{i+1}

print(f"\nCheck: t_1 * P_0 should be P_1")
test_point = int(t_chain[1]) * P_points[0]
print(f"  t_1 * P_0 = {test_point}")
print(f"  P_1 = {P_points[1]}")
print(f"  Equal: {test_point == P_points[1]}")

# For a random t_0, this almost certainly fails.
# For the correct t_0, all such checks should pass.

print("\n=== Summary ===")
print("The problem requires finding t_0 such that:")
print("1. t_0 * P_0 = P_1 (ECDLP)")
print("2. t_1(t_0) * P_1 = P_2 (derived from constraint)")
print("3. etc.")
print("\nAll constraints are determined by t_0 alone.")
print("The 'modules' hint might refer to the structure of the Mobius constraint module.")
