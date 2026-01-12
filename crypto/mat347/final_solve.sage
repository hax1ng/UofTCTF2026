#!/usr/bin/env sage
"""
Final solver for buggy ECDSA.

Bug: s = k^(-1)*z + x*r  (instead of s = k^(-1)*(z+x*r))

Key equations:
- From buggy formula: k = z/(s - x*r)
- For two signatures: x = (t*s_0 - s_1)/(t*r_0 - r_1) where t = k_0/k_1
- EC constraint: t_0 * P_0 = P_1 where P_i = s_i*G - r_i*Q

The EC constraint is ECDLP. But with 50 signatures, we have redundancy.

NEW APPROACH: Use the fact that P_i = (s_i - r_i*x)*G.

The ECDLP constraint t_0*P_0 = P_1 gives:
t_0*(s_0 - r_0*x)*G = (s_1 - r_1*x)*G
=> t_0*(s_0 - r_0*x) = s_1 - r_1*x (mod n)

This is ONE equation in TWO unknowns (t_0, x).

But we have MANY such equations from many signature pairs!

For pairs (0,1), (1,2), ..., we have:
t_0*(s_0 - r_0*x) = s_1 - r_1*x
t_1*(s_1 - r_1*x) = s_2 - r_2*x
...

And the Mobius constraints relate consecutive t values.

The key insight: we can ELIMINATE t values by multiplying!

From consecutive equations:
t_0*t_1*(s_0 - r_0*x) = (s_2 - r_2*x)

Let u = t_0*t_1. This is a function of x (via Mobius).

Actually, let's try a different approach: use resultants!

From t_0*(s_0 - r_0*x) = s_1 - r_1*x:
t_0 = (s_1 - r_1*x)/(s_0 - r_0*x)

Substituting into the Mobius constraint for t_1:
t_1 = (-B_0*t_0 - D_0)/(A_0*t_0)
    = (-B_0*(s_1 - r_1*x)/(s_0 - r_0*x) - D_0) / (A_0*(s_1 - r_1*x)/(s_0 - r_0*x))
    = (-B_0*(s_1 - r_1*x) - D_0*(s_0 - r_0*x)) / (A_0*(s_1 - r_1*x))

And from the EC constraint for t_1:
t_1*(s_1 - r_1*x) = s_2 - r_2*x
t_1 = (s_2 - r_2*x)/(s_1 - r_1*x)

Equating:
(-B_0*(s_1 - r_1*x) - D_0*(s_0 - r_0*x)) / (A_0*(s_1 - r_1*x)) = (s_2 - r_2*x)/(s_1 - r_1*x)

Cross multiply:
(-B_0*(s_1 - r_1*x) - D_0*(s_0 - r_0*x)) * (s_1 - r_1*x) = A_0*(s_1 - r_1*x)*(s_2 - r_2*x)

Divide by (s_1 - r_1*x) (assuming nonzero):
-B_0*(s_1 - r_1*x) - D_0*(s_0 - r_0*x) = A_0*(s_2 - r_2*x)

Rearrange:
-B_0*s_1 + B_0*r_1*x - D_0*s_0 + D_0*r_0*x = A_0*s_2 - A_0*r_2*x

Collect x terms:
x*(B_0*r_1 + D_0*r_0 + A_0*r_2) = A_0*s_2 + B_0*s_1 + D_0*s_0

So: x = (A_0*s_2 + B_0*s_1 + D_0*s_0) / (A_0*r_2 + B_0*r_1 + D_0*r_0)

But we saw that the denominator is 0! This means the equation is consistent for all x.

Let me reconsider. The issue is that the Mobius constraint encodes EXACTLY the EC relationship.

NEW IDEA: The "modules" hint might refer to using multiple DATA SETS.

What if we need to connect to the server multiple times to get different (cnt_0, x) pairs?

Actually wait - let me re-examine the CORRECT constraint equations.

The Mobius constraint comes from requiring that x is consistent across pairs:
x = (t_0*s_0 - s_1)/(t_0*r_0 - r_1) = (t_1*s_1 - s_2)/(t_1*r_1 - r_2)

Let me expand this correctly...
"""

from hashlib import sha256

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

def long_to_bytes(n, length=None):
    if length is None:
        length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, 'big')

exec(open('data.py').read())

# Setup curve (define p if not in data.py)
if 'p' not in dir():
    p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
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

print("=== Analyzing the constraint structure ===")

r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

# The consistency condition for x:
# x = (t_0*s_0 - s_1)/(t_0*r_0 - r_1) = (t_1*s_1 - s_2)/(t_1*r_1 - r_2)

# Cross multiplying:
# (t_0*s_0 - s_1)*(t_1*r_1 - r_2) = (t_1*s_1 - s_2)*(t_0*r_0 - r_1)

# Expanding:
# t_0*s_0*t_1*r_1 - t_0*s_0*r_2 - s_1*t_1*r_1 + s_1*r_2
# = t_1*s_1*t_0*r_0 - t_1*s_1*r_1 - s_2*t_0*r_0 + s_2*r_1

# Collecting terms:
# t_0*t_1*(s_0*r_1 - s_1*r_0) + t_0*(-s_0*r_2 + s_2*r_0) + t_1*(-s_1*r_1 + s_1*r_1) + (s_1*r_2 - s_2*r_1) = 0

# Wait, the t_1 term has coefficient (-s_1*r_1 + s_1*r_1) = 0!

# So: A*t_0*t_1 + B*t_0 + D = 0
# where:
# A = s_0*r_1 - s_1*r_0
# B = s_2*r_0 - s_0*r_2
# D = s_1*r_2 - s_2*r_1

print("Verifying constraint coefficients...")
A_check = (s0*r1 - s1*r0) % n
B_check = (s2*r0 - s0*r2) % n
D_check = (s1*r2 - s2*r1) % n

print(f"A = {A_check}")
print(f"B = {B_check}")
print(f"D = {D_check}")

# These should match our earlier computation (with possibly different signs)

# From A*t_0*t_1 + B*t_0 + D = 0:
# t_1 = (-B*t_0 - D) / (A*t_0)

# For the CORRECT x, we also have:
# t_0 = (s_1 - x*r_1)/(s_0 - x*r_0)
# t_1 = (s_2 - x*r_2)/(s_1 - x*r_1)

# Let's verify: does t_1 from Mobius equal t_1 from definition?

# t_1 (definition) = (s_2 - x*r_2)/(s_1 - x*r_1)
# t_0 (definition) = (s_1 - x*r_1)/(s_0 - x*r_0)

# t_1 (Mobius) = (-B*t_0 - D) / (A*t_0)
#              = (-B*(s_1 - x*r_1)/(s_0 - x*r_0) - D) / (A*(s_1 - x*r_1)/(s_0 - x*r_0))

# Let's simplify. Define:
# num = -B*(s_1 - x*r_1) - D*(s_0 - x*r_0)
# den = A*(s_1 - x*r_1)

# t_1 (Mobius) = num / (den / (s_0 - x*r_0)) = num * (s_0 - x*r_0) / den

# Actually, let me compute this symbolically.

print("\n=== Symbolic verification ===")

R.<X> = PolynomialRing(QQ)  # X represents x

# Express t_0 and t_1 as functions of X
t0_num = s1 - X*r1
t0_den = s0 - X*r0
t1_num = s2 - X*r2
t1_den = s1 - X*r1

# t_1 from Mobius constraint:
# t_1 = (-B*t_0 - D) / (A*t_0)
# = (-B*(t0_num/t0_den) - D) / (A*(t0_num/t0_den))
# = (-B*t0_num - D*t0_den) / (A*t0_num)

mobius_num = -B_check*t0_num - D_check*t0_den
mobius_den = A_check*t0_num

# t_1 from definition:
def_num = t1_num
def_den = t1_den

# For these to be equal:
# mobius_num / mobius_den = def_num / def_den
# mobius_num * def_den = def_num * mobius_den

lhs = mobius_num * def_den
rhs = def_num * mobius_den

# Both are polynomials in X
print(f"LHS degree: {lhs.degree()}")
print(f"RHS degree: {rhs.degree()}")

# If LHS - RHS = 0, they're equal for all X
diff = (lhs - rhs).change_ring(Zn)
print(f"Difference: {diff}")

# This should be 0 (as a polynomial)

print("\n=== Key insight ===")
print("The Mobius constraint is DERIVED from requiring consistent x.")
print("So it's automatically satisfied for ANY x.")
print("This explains why we can't derive x from the Mobius constraints alone.")
print("")
print("We need the EC constraint t_0*P_0 = P_1, which requires solving ECDLP.")

# However! Let me try a different approach.
# What if we use the relationship between signatures and EC directly?

print("\n=== Direct attack using EC arithmetic ===")

# From the buggy formula: s = k^{-1}*z + x*r
# We have: k = z/(s - x*r)
# So: k*G = (z/(s - x*r))*G = z*G * (s - x*r)^{-1}

# For the correct x and k, (k*G).x_coord = r.

# Let's define F(x) = (z*G * (s_0 - x*r_0)^{-1}).x_coord
# For the correct x, F(x) = r_0.

# This is an equation in x! But computing F(x) involves scalar inversion on the curve,
# which is not a polynomial operation.

# Actually, k = z/(s_0 - x*r_0) is a scalar. So k*G is well-defined.
# The x-coordinate of k*G should equal r_0.

# Let's think about this geometrically.
# k*G is a point on the curve.
# As k varies, k*G traces out the entire curve (since G has full order).
# The equation (k*G).x_coord = r_0 has exactly 2 solutions for k (or 0, or 1 for special cases).

# So for a given r_0, there are (at most) 2 values of k that work.
# These correspond to the two y-values for x-coord = r_0.

# Now, k = z/(s_0 - x*r_0). So:
# k is a Mobius transformation in x.

# For the k values that satisfy (k*G).x_coord = r_0, we get the corresponding x values.

# Let's compute these!

print("Finding k values such that (k*G).x = r_0...")

# Find points on curve with x-coord = r_0
y0_sq = K(r0)^3 + a_curve*K(r0) + b_curve
if y0_sq.is_square():
    y0_pos = y0_sq.sqrt()
    y0_neg = -y0_pos
    R0_pos = E(r0, y0_pos)
    R0_neg = E(r0, y0_neg)
    print(f"R_0 (pos y) = {R0_pos}")
    print(f"R_0 (neg y) = {R0_neg}")

    # R_0 = k*G => k = ECDLP(R_0, G)
    # This is hard to compute directly.

    # But we can use the relationship:
    # k = z/(s_0 - x*r_0)
    # And: x*G = Q

    # So: k*G = R_0
    # => z*G / (s_0 - x*r_0) = R_0 (where / means scalar inverse)
    # => z*G = (s_0 - x*r_0) * R_0
    # => z*G = s_0*R_0 - x*r_0*R_0
    # => x*r_0*R_0 = s_0*R_0 - z*G
    # => x*R_0 = (s_0*R_0 - z*G) / r_0 (scalar division)
    # => x*R_0 = (s_0*R_0 - z*G) * r_0^{-1}

    r0_inv = int(pow(r0, -1, n))
    LHS_pos = r0_inv * (int(s0) * R0_pos - int(z) * G)
    LHS_neg = r0_inv * (int(s0) * R0_neg - int(z) * G)

    print(f"\nx*R_0 (pos y case) = {LHS_pos}")
    print(f"x*R_0 (neg y case) = {LHS_neg}")

    # Now, x*R_0 = x*k*G = k*(x*G) = k*Q
    # So we need: LHS = k*Q

    # If we knew k, we could compute k*Q and check.
    # But k is unknown...

    # However! We can use the SECOND signature to get another constraint.

    print("\n=== Using second signature ===")

    r1, s1 = signatures[1]
    y1_sq = K(r1)^3 + a_curve*K(r1) + b_curve
    if y1_sq.is_square():
        y1_pos = y1_sq.sqrt()
        R1_pos = E(r1, y1_pos)
        R1_neg = E(r1, -y1_pos)

        r1_inv = int(pow(r1, -1, n))

        # x*R_1 = (s_1*R_1 - z*G) * r_1^{-1}
        xR1_pos_pos = r1_inv * (int(s1) * R1_pos - int(z) * G)  # pos y for both
        xR1_pos_neg = r1_inv * (int(s1) * R1_neg - int(z) * G)

        print(f"x*R_1 (pos y case) = {xR1_pos_pos}")

        # Now we have:
        # x*R_0 = k_0*Q  (for correct R_0 sign)
        # x*R_1 = k_1*Q  (for correct R_1 sign)

        # Ratio: (x*R_0) / (x*R_1) = k_0/k_1 = t_0 (in ECDLP sense)

        # Actually, this gives us:
        # t_0 = ECDLP(x*R_0, x*R_1)

        # And from earlier:
        # t_0 = ECDLP(P_1, P_0) where P_i = s_i*G - r_i*Q

        # For these to match, we need the correct sign choices for R_0, R_1.

        print("\n=== Trying all sign combinations ===")

        for sign0 in [0, 1]:
            for sign1 in [0, 1]:
                R0 = R0_pos if sign0 == 0 else R0_neg
                R1 = R1_pos if sign1 == 0 else R1_neg

                # Compute x*R_i
                xR0 = r0_inv * (int(s0) * R0 - int(z) * G)
                xR1 = r1_inv * (int(s1) * R1 - int(z) * G)

                # For these to satisfy t_0 * xR0 = xR1 (where t_0 = k_0/k_1):
                # We need to find t_0 such that ECDLP(xR1, xR0) = t_0
                # And also P_1 = t_0 * P_0

                # Let's compute P_0 and P_1
                P0 = int(s0) * G - int(r0) * Q
                P1 = int(s1) * G - int(r1) * Q

                # If the sign choices are correct, then:
                # ECDLP(xR1, xR0) = ECDLP(P_1, P_0)
                # This means: xR1 and P_1 are the same scalar multiple of xR0 and P_0 respectively

                # Let's check if xR1/xR0 = P_1/P_0 (in ECDLP sense)
                # This is equivalent to: xR1*P_0 = P_1*xR0 (cross product in a sense)
                # But these are EC points, not numbers...

                # Actually, if t*xR0 = xR1 and t*P_0 = P_1 for the SAME t, then:
                # ECDLP(xR1, xR0) = ECDLP(P_1, P_0) = t

                # We can verify by checking if: ECDLP(xR1*P_0, xR0*P_1) = 1
                # But this requires computing ECDLP...

                # Different approach: check if xR1 and P_1 are "compatible"
                # meaning xR1 - P_1 and xR0 - P_0 have a specific relationship

                print(f"Signs ({sign0}, {sign1}):")
                print(f"  xR0 = {xR0}")
                print(f"  xR1 = {xR1}")

                # For the correct signs, xR0 = k_0*Q and xR1 = k_1*Q
                # So xR0 and xR1 should both be multiples of Q!

                # Let's check if xR0 is on the line from O through Q
                # (i.e., if xR0 = m*Q for some m)

                # If xR0 = k_0*Q, then xR0 - k_0*Q = O
                # But we don't know k_0...

                # However, we can check if xR0 and Q are "proportional" by seeing if
                # the Weil pairing e(xR0, P) = e(Q, P)^{k_0} for some auxiliary point P
                # But this doesn't help without knowing k_0.

                # ACTUALLY! Here's the key insight:
                # x*R_0 = k_0*Q  and  x*R_1 = k_1*Q
                # So x*R_0 / x*R_1 = k_0/k_1 = t_0

                # Also, R_0 = k_0*G and R_1 = k_1*G
                # So R_0 / R_1 = k_0/k_1 = t_0 (same t_0!)

                # This means: ECDLP(R_0, R_1) = ECDLP(xR_0, xR_1) = t_0

                # Let's verify: ECDLP(R_0, R_1) should equal ECDLP(P_1, P_0)
                # (Both equal t_0)

                # We can check this by testing: t*R_1 = R_0 iff t*P_0 = P_1
                # Since ECDLP is unique (for points of prime order), this must hold.

                # But we can verify WITHOUT computing t:
                # If ECDLP(R_0, R_1) = ECDLP(P_1, P_0), then for any point W:
                # R_0 + ECDLP(R_0, R_1)*W should have a consistent relationship with
                # P_1 + ECDLP(P_1, P_0)*W

                # Actually, the cleanest check is:
                # R_0 and R_1 are in the same coset structure as P_1 and P_0.
                # Specifically: ECDLP(R_0, R_1) = ECDLP(P_1, P_0) means
                # R_0*P_0 = R_1*P_1 (in some product sense)

                # For EC points, we can use the DETERMINANT check:
                # If (a, b) and (c, d) represent pairs of scalars such that
                # a*G = A, b*G = B, c*G = C, d*G = D, then
                # a/b = c/d iff a*d = b*c

                # Here: R_0 = k_0*G, R_1 = k_1*G, and we want to check k_0/k_1 = t_0

                # From P_1 = t_0*P_0:
                # s_1*G - r_1*Q = t_0*(s_0*G - r_0*Q)
                # (s_1 - t_0*s_0)*G = (r_1 - t_0*r_0)*Q = (r_1 - t_0*r_0)*x*G
                # s_1 - t_0*s_0 = (r_1 - t_0*r_0)*x
                # t_0 = (s_1 - x*r_1)/(s_0 - x*r_0)

                # And k_0/k_1 = t_0 means:
                # k_0 = t_0*k_1

                # Since k_i = z/(s_i - x*r_i):
                # z/(s_0 - x*r_0) = t_0 * z/(s_1 - x*r_1)
                # (s_1 - x*r_1)/(s_0 - x*r_0) = t_0

                # This is exactly the formula we have! So it's self-consistent.

                print("(Checking consistency...)")

        # I realize the issue: ALL sign combinations will give consistent results
        # because the formula is self-consistent. The question is which sign
        # gives the CORRECT x (the one satisfying x*G = Q).

        print("\n=== Finding x via direct computation ===")

        # From x*R_0 = k_0*Q:
        # x * R_0 = k_0 * Q
        # x * k_0 * G = k_0 * x * G (since R_0 = k_0*G and Q = x*G)
        # This is tautologically true for any k_0!

        # So we can't use this to find x directly.

        # The fundamental problem: we have relations involving x and k_i,
        # but eliminating the k_i leaves us with tautologies.

        print("The algebraic constraints are self-consistent and don't uniquely determine x.")
        print("We need to solve ECDLP to find the correct t_0.")

else:
    print(f"No point with x-coord = r_0 (shouldn't happen)")

print("\n=== Alternative: use hash relationship ===")
print("k_i = h(str(cnt + i*c))")
print("If we could find cnt, we'd know all k_i and thus x.")
print("But cnt is 256-bit, making brute force infeasible.")
print("")
print("The 'modules' hint might refer to a lattice attack that I'm missing...")

# Last attempt: check if the problem has a small cnt or special structure
print("\n=== Checking for special structure in the data ===")

# Check if any r values are special (small, related, etc.)
r_values = [r for r, s in signatures]
print(f"Min r: {min(r_values)}")
print(f"Max r: {max(r_values)}")
print(f"Any r < 2^128? {any(r < 2**128 for r in r_values)}")
print(f"Any r > n - 2^128? {any(r > n - 2**128 for r in r_values)}")
