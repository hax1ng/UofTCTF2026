#!/usr/bin/env sage
from hashlib import sha256
import binascii

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

def long_to_bytes(n, length=None):
    if length is None:
        length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, 'big')

# Import data
exec(open('data.py').read())

# Setup curve (NIST P-256)
K = GF(p)
a = K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
b = K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
E = EllipticCurve(K, (a, b))
G = E(Gx, Gy)
Q = E(Qx, Qy)
E.set_order(n * 0x1)

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

print(f"Loaded {len(signatures)} signatures")
print(f"z = {z}")
print(f"c = {c}")

# The buggy ECDSA: s = k^(-1)*z + x*r (instead of k^(-1)*(z+x*r))
# This gives: k = z / (s - x*r) mod n

# For the correct x, we can verify by checking (k*G).x == r

# Key insight from analysis:
# From consecutive signatures, we have constraint:
# A*t0*t1 + B*t0 + C = 0 (mod n)
# where t_i = k_i / k_{i+1}

# Let's compute these constraints and see the structure

print("\n=== Computing constraint coefficients ===")

# For each triple (i, i+1, i+2):
# A_i = s_i*r_{i+1} - s_{i+1}*r_i
# B_i = s_{i+2}*r_i - s_i*r_{i+2}
# C_i = s_{i+1}*r_{i+2} - s_{i+2}*r_{i+1}
# Equation: A_i*t_i*t_{i+1} + B_i*t_i + C_i = 0 (mod n)

constraints = []
for i in range(len(signatures) - 2):
    r_i, s_i = signatures[i]
    r_i1, s_i1 = signatures[i+1]
    r_i2, s_i2 = signatures[i+2]

    A = (s_i * r_i1 - s_i1 * r_i) % n
    B = (s_i2 * r_i - s_i * r_i2) % n
    C = (s_i1 * r_i2 - s_i2 * r_i1) % n

    constraints.append((A, B, C))

print(f"Generated {len(constraints)} constraint equations")
print(f"First constraint: A={constraints[0][0]}, B={constraints[0][1]}, C={constraints[0][2]}")

# Now, given t_0, we can compute t_1, t_2, ... recursively:
# t_{i+1} = (-B_i*t_i - C_i) / (A_i*t_i) if A_i*t_i != 0

# Let's verify this chain rule.
# If we had the correct t_0, we could derive all t_i and then compute x.

# For verification, let me try small cnt values and see if the derived t values are consistent.

print("\n=== Testing with small cnt values ===")

def compute_t_chain(t0, constraints, n):
    """Given t0, compute the chain of t values."""
    t_vals = [t0]
    for A, B, C in constraints:
        t_prev = t_vals[-1]
        denom = (A * t_prev) % n
        if denom == 0:
            return None  # Invalid chain
        t_next = ((-B * t_prev - C) * pow(int(denom), -1, n)) % n
        t_vals.append(t_next)
    return t_vals

def verify_t_with_hash(t_vals, cnt, c, n):
    """Check if t values are consistent with hash sequence starting at cnt."""
    for i, t in enumerate(t_vals):
        k_i = h(str(cnt + i * c))
        k_i1 = h(str(cnt + (i+1) * c))
        expected_t = (k_i * pow(k_i1, -1, n)) % n
        if t != expected_t:
            return False
    return True

# Try small cnt values
for cnt in range(100):
    # Compute k_0 and k_1 from hash
    k0 = h(str(cnt))
    k1 = h(str(cnt + c))
    t0 = (k0 * pow(k1, -1, n)) % n

    # Compute the t chain
    t_chain = compute_t_chain(t0, constraints, n)
    if t_chain is None:
        continue

    # Verify against hash sequence
    if verify_t_with_hash(t_chain, cnt, c, n):
        print(f"Found valid cnt = {cnt}!")

        # Compute x from first signature
        r0, s0 = signatures[0]
        # k_0 * (s_0 - x * r_0) = z
        # x = (s_0 * k_0 - z) / (k_0 * r_0)
        x = ((s0 * k0 - z) * pow(int(k0 * r0), -1, n)) % n
        print(f"x = {x}")

        # Verify x against Q
        if x * G == Q:
            print("Verified: x*G == Q!")
        else:
            print("Warning: x*G != Q, might be wrong")

        break
else:
    print("No valid cnt found in [0, 100)")

# Since brute force won't find the solution, let's try a smarter approach.

# Key observation: the t values form a CHAIN determined by constraints.
# The chain is parameterized by t_0.
# The hash sequence also forms a chain parameterized by cnt.

# For the CORRECT (t_0, cnt), both chains match.

# Approach: Use the EC point constraints to derive information about k values.

print("\n=== Analyzing EC point constraints ===")

# From s_i * R_i - z * G = k_i * r_i * Q, we can derive relationships.
# Let's compute A_i = s_i * R_i - z * G for each signature.

R_points = []
A_points = []

for i, (r_i, s_i) in enumerate(signatures[:10]):  # Just first 10 for now
    # Find R_i (point with x-coord r_i)
    y_squared = K(r_i)^3 + a*K(r_i) + b
    if y_squared.is_square():
        y_i = y_squared.sqrt()
        R_pos = E(r_i, y_i)
        R_neg = E(r_i, -y_i)
        R_points.append((R_pos, R_neg))

        # Compute A for positive y choice
        A_pos = int(s_i) * R_pos - int(z) * G
        A_neg = int(s_i) * R_neg - int(z) * G
        A_points.append((A_pos, A_neg))
    else:
        print(f"No point for r_{i}")
        R_points.append(None)
        A_points.append(None)

print(f"Computed {len(A_points)} A points")

# For correct R choices: A_i = k_i * r_i * Q
# Let's check if there's a simple relationship between A points.

# For consecutive A points with correct signs:
# A_i = k_i * r_i * Q
# A_{i+1} = k_{i+1} * r_{i+1} * Q
# A_i / A_{i+1} = (k_i * r_i) / (k_{i+1} * r_{i+1})
#              = (t_i * r_i) / r_{i+1} where t_i = k_i / k_{i+1}

# The ratio t_i is constrained by our earlier equations.

print("\n=== Trying to find correct R sign choices ===")

# Brute force approach for small number of signatures
# Try all 2^m sign combinations

m_small = 4  # Start with just 4 signatures
print(f"Trying 2^{m_small} = {2**m_small} sign combinations")

def verify_signs(sign_choices, signatures, z, n, G, Q, c, constraints):
    """Verify if the sign choices are consistent."""
    # Compute A_i for each sign choice
    A_list = []
    R_list = []

    for i, ((R_pos, R_neg), (A_pos, A_neg)) in enumerate(zip(R_points[:len(sign_choices)], A_points[:len(sign_choices)])):
        if sign_choices[i] == 0:
            A_list.append(A_pos)
            R_list.append(R_pos)
        else:
            A_list.append(A_neg)
            R_list.append(R_neg)

    # Check if A_i = k_i * r_i * Q is consistent
    # This means A_i / (r_i * Q) should be a scalar k_i

    # For A_i = k_i * r_i * Q:
    # A_i = r_i * (k_i * Q)
    # So A_i / r_i = k_i * Q (where / is scalar inverse multiplication)

    # Let B_i = A_i * inverse(r_i) = k_i * Q
    # All B_i should be scalar multiples of Q.

    # B_i = k_i * Q
    # B_j = k_j * Q
    # B_i - (k_i/k_j) * B_j = O (point at infinity)

    # Using the constraint equations, k_i/k_j is determined by t values.

    # Actually, let me just check if the sign choice gives consistent x.

    # From first signature with chosen R:
    # s_0 * R_0 - z * G = k_0 * r_0 * Q
    # If we compute A_0 = s_0 * R_0 - z * G, and this equals k_0 * r_0 * Q,
    # then k_0 = A_0 / (r_0 * Q) (in discrete log sense).

    # We can't compute discrete log, but we can check CONSISTENCY.

    # From the buggy ECDSA: k_i * (s_i - x * r_i) = z
    # So: x = (s_i * k_i - z) / (k_i * r_i)

    # For all signatures, x should be the same.

    # Without knowing k_i, we can't directly compute x.
    # But we can use the relationship: x * G = Q.

    # From A_i = k_i * r_i * Q:
    # A_i = r_i * (k_i * Q) = r_i * k_i * x * G (since Q = x*G)
    # And A_i = s_i * R_i - z * G = s_i * k_i * G - z * G = (s_i * k_i - z) * G

    # So: (s_i * k_i - z) * G = r_i * k_i * x * G
    # => s_i * k_i - z = r_i * k_i * x (as scalars)
    # => k_i * (s_i - r_i * x) = z
    # This is just the buggy ECDSA equation again.

    # Without additional constraints, we can't determine x from sign choices alone.

    return False  # Placeholder

# Actually, let me try a different approach.
# The key insight is that for the CORRECT sign choices:
# 1. The derived k values satisfy (k_i * G).x = r_i
# 2. The k values are consistent with the hash sequence

# The second constraint involves cnt, which is unknown.
# But we can eliminate cnt by checking CONSISTENCY of the t ratios.

# For consecutive k values: t_i = k_i / k_{i+1}
# These t values must satisfy the constraint equations.

# From the buggy ECDSA with the CORRECT sign choice:
# x = (t_i * s_i - s_{i+1}) / (t_i * r_i - r_{i+1})

# For ALL pairs, x should be the same!

# So the attack is:
# 1. For each sign choice combination:
#    a. Compute t_i from the EC constraint A_i = k_i * r_i * Q.
#    b. Check if x = (t_i * s_i - s_{i+1}) / (t_i * r_i - r_{i+1}) is consistent for all pairs.
#    c. If consistent, we found the correct sign choice.

# But step (a) still requires knowing k_i, which is the discrete log.

# Hmm, let me think about this differently.

# Actually, we DON'T need to compute t_i from discrete log.
# We can use the constraint equations to express t_i in terms of t_0.
# Then for each candidate t_0, we get a candidate x.
# We can verify x by checking x * G == Q.

# But t_0 is 256-bit, so we can't enumerate.

# UNLESS we can use the EC constraint to determine t_0!

# Here's the key: for the CORRECT sign choices, the x computed from any pair
# should satisfy x * G = Q.

# Let's express x in terms of t_0:
# x(t_0) = (t_0 * s_0 - s_1) / (t_0 * r_0 - r_1)

# For the correct t_0, x(t_0) * G = Q.

# This is ONE equation in ONE unknown (t_0)!

# Let me expand: x(t_0) * G = Q
# => (t_0 * s_0 - s_1) / (t_0 * r_0 - r_1) * G = Q
# => (t_0 * s_0 - s_1) * G = (t_0 * r_0 - r_1) * Q

# This is an EC point equation! Let me compute both sides.

r0, s0 = signatures[0]
r1, s1 = signatures[1]

print("\n=== Setting up EC equation for t_0 ===")

# LHS: (t_0 * s_0 - s_1) * G = t_0 * s_0 * G - s_1 * G
# RHS: (t_0 * r_0 - r_1) * Q = t_0 * r_0 * Q - r_1 * Q

# Rearranging: t_0 * (s_0 * G - r_0 * Q) = s_1 * G - r_1 * Q
# => t_0 * (s_0 * G - r_0 * Q) = s_1 * G - r_1 * Q

P1 = int(s0) * G - int(r0) * Q  # Coefficient of t_0
P2 = int(s1) * G - int(r1) * Q  # Constant term

print(f"P1 = s_0*G - r_0*Q = {P1}")
print(f"P2 = s_1*G - r_1*Q = {P2}")

# The equation is: t_0 * P1 = P2
# This means: P2 = t_0 * P1
# So t_0 = discrete_log(P2, P1)

# If P1 != O (not point at infinity), then t_0 is uniquely determined!

if P1 == E(0):
    print("P1 is the point at infinity - special case")
else:
    print("P1 is not O, so t_0 is uniquely determined (as ECDLP)")

    # The equation P2 = t_0 * P1 is ECDLP with base P1.
    # This is hard in general, but we can CHECK if a candidate t_0 satisfies it.

    # For small t_0:
    print("Checking small t_0 values...")
    for t_0_test in range(1, 100):
        if t_0_test * P1 == P2:
            print(f"Found t_0 = {t_0_test}!")
            break
    else:
        print("t_0 is not small (as expected)")

    # Also check if P1 and P2 generate the same subgroup
    # (they should, since the curve has prime order)
    print(f"Order of P1: {P1.order()}")
    print(f"Order of P2: {P2.order()}")

print("\n=== Summary ===")
print("The equation t_0 * P1 = P2 uniquely determines t_0.")
print("P1 = s_0*G - r_0*Q and P2 = s_1*G - r_1*Q are computable.")
print("Finding t_0 requires solving ECDLP, which is hard.")
print("")
print("However, this gives us a VERIFICATION oracle:")
print("Given a candidate t_0, check if t_0 * P1 == P2.")
print("The correct t_0 = k_0/k_1 = h(str(cnt))/h(str(cnt+c)) for some cnt.")
print("Finding cnt still requires brute force.")
