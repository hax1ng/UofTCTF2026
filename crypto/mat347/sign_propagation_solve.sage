#!/usr/bin/env sage
"""
Sign Propagation Attack on Buggy ECDSA

The bug is: s = k^(-1)*z + x*r (instead of s = k^(-1)*(z+x*r))

Key insight: B_i = (s_i*R_i - z*G)/r_i = k_i * Q for correct R_i sign choice.
All B_i are scalar multiples of Q.

The Möbius constraints propagate sign choices, reducing 2^n to just 2 possibilities.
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

print("=== Sign Propagation Attack on Buggy ECDSA ===")
print(f"Loaded {len(signatures)} signatures")
print(f"z = {z}")

# Find R points (both signs) for each signature
R_points = []
for i, (r_i, s_i) in enumerate(signatures):
    y_sq = K(r_i)^3 + a_curve*K(r_i) + b_curve
    if y_sq.is_square():
        y = y_sq.sqrt()
        R_pos = E(r_i, y)
        R_neg = E(r_i, -y)
        R_points.append((R_pos, R_neg))
    else:
        print(f"ERROR: No point for r_{i}")
        R_points.append((None, None))

print(f"Computed R points for {len(R_points)} signatures")

# Compute B_i = (s_i*R_i - z*G) / r_i for each sign choice
# For correct sign: B_i = k_i * Q

def compute_B(i, sign):
    """Compute B_i for given sign choice (0=pos, 1=neg)"""
    r_i, s_i = signatures[i]
    R_i = R_points[i][sign]
    if R_i is None:
        return None
    B_i = int(s_i) * R_i - int(z) * G
    B_i = int(pow(r_i, -1, n)) * B_i  # Divide by r_i
    return B_i

print("\n=== Method 1: Check B_i consistency ===")
print("For correct signs, all B_i = k_i * Q should be multiples of Q")

# For correct sign choices, B_i/B_j should equal k_i/k_j
# And the Möbius constraint says k_i/k_j = (s_j - x*r_j)/(s_i - x*r_i)

# Try both initial signs
for initial_sign in [0, 1]:
    print(f"\n--- Trying initial sign = {initial_sign} ---")

    # Compute B_0
    B_0 = compute_B(0, initial_sign)
    if B_0 is None:
        continue

    print(f"B_0 = {B_0}")

    # For B_0 = k_0 * Q to hold, B_0 should be a scalar multiple of Q
    # Check by verifying B_0 and Q generate the same subgroup
    # (they always do on prime order curve, but the key is finding the scalar)

    # Key insight: if B_i = k_i * Q, then for consecutive i:
    # B_i / B_{i+1} = k_i / k_{i+1} = t_i (the Möbius ratio)

    # We can compute t_i from the algebraic constraint:
    # t_i = (s_{i+1} - x*r_{i+1}) / (s_i - x*r_i)
    # But we need x...

    # Alternative: use the EC point relationship
    # t_i * P_i = P_{i+1} where P_i = s_i*G - r_i*Q

    # The t_i is ECDLP(P_{i+1}, P_i). We can't compute this directly.

    # BUT! The Möbius constraint relates consecutive t values:
    # A*t_i*t_{i+1} + B*t_i + D = 0

    # This means if we knew t_0, we could compute all t_i.
    # And from t_0, we get x = (t_0*s_0 - s_1)/(t_0*r_0 - r_1)

print("\n=== Method 2: Polynomial system ===")
print("Express everything in terms of x and solve")

# From the buggy formula: k_i = z / (s_i - x*r_i)
# For this to be valid, (k_i * G).x_coord = r_i must hold

# Let's set up the polynomial system in x
# The constraint is: for each i, there exists k_i such that:
# 1. k_i = z / (s_i - x*r_i)  [from buggy formula]
# 2. (k_i * G).x_coord = r_i  [EC constraint]

# Combining: (z / (s_i - x*r_i)) * G has x-coord r_i
# This is one constraint per signature

# For the CORRECT x, all these hold simultaneously

# Let's try a numerical approach: compute x from pairs of B points
print("\nTrying to find x using B point ratios...")

for sign0 in [0, 1]:
    for sign1 in [0, 1]:
        B_0 = compute_B(0, sign0)
        B_1 = compute_B(1, sign1)

        if B_0 is None or B_1 is None:
            continue

        # If B_0 = k_0*Q and B_1 = k_1*Q, then
        # B_0 = (k_0/k_1) * B_1
        # => t_0 * B_1 = B_0 (where t_0 = k_0/k_1)

        # From t_0 = k_0/k_1 = (s_1 - x*r_1)/(s_0 - x*r_0), we get:
        # x = (t_0*s_0 - s_1) / (t_0*r_0 - r_1)

        # And from B_0 = t_0*B_1:
        # t_0 = ECDLP(B_0, B_1)

        # Since we can't compute ECDLP directly, let's try:
        # If B_0 = k_0*Q and B_1 = k_1*Q, and we know the relationship
        # k_0/k_1 must equal (s_1 - x*r_1)/(s_0 - x*r_0)

        # But we can verify: does there exist x such that
        # B_0 = [(s_1 - x*r_1)/(s_0 - x*r_0)] * B_1?

        # Cross multiply:
        # B_0 * (s_0 - x*r_0) = B_1 * (s_1 - x*r_1)
        # s_0*B_0 - x*r_0*B_0 = s_1*B_1 - x*r_1*B_1
        # s_0*B_0 - s_1*B_1 = x*(r_0*B_0 - r_1*B_1)

        r0, s0 = signatures[0]
        r1, s1 = signatures[1]

        LHS = int(s0)*B_0 - int(s1)*B_1
        RHS_base = int(r0)*B_0 - int(r1)*B_1

        if RHS_base == E(0):
            print(f"  Signs ({sign0}, {sign1}): RHS_base = O, checking LHS...")
            if LHS == E(0):
                print(f"    Both O - indeterminate")
            else:
                print(f"    LHS != O - inconsistent")
            continue

        # x = ECDLP(LHS, RHS_base)
        # We need LHS to be a scalar multiple of RHS_base
        # If so, that scalar is x!

        # For EC points, A = x*B iff there exists scalar x with A = x*B
        # On prime order curve, this always holds (any point is a multiple of any other non-O point)
        # So the question is: what is x?

        # We can verify by checking if x*G = Q for the computed x

        # To compute x = ECDLP(LHS, RHS_base), we need to solve discrete log
        # But we can VERIFY a candidate x!

        # The key insight: x*RHS_base = LHS must hold
        # And x*G = Q must also hold

        # From x*RHS_base = LHS and x*G = Q:
        # (LHS)*ECDLP(G, RHS_base) = Q
        # Or: ECDLP(LHS, RHS_base) * G = Q

        # So if ECDLP(LHS, RHS_base) * G = Q, we found x!

        # We can check: LHS * ECDLP(G, RHS_base) = Q
        # Equivalent: ECDLP(Q, G) * RHS_base = LHS (but ECDLP(Q,G) is x, unknown)

        # DIFFERENT APPROACH: Use the fact that if x*RHS_base = LHS and x*G = Q,
        # then LHS - x*RHS_base = O and Q - x*G = O
        # These share the same x!

        # So: LHS * G = x * RHS_base * G ... hmm this involves products

        # Actually, the cleanest check:
        # If x = ECDLP(LHS, RHS_base) = ECDLP(Q, G), then:
        # LHS / RHS_base = Q / G (in ECDLP sense)
        # => LHS * G = Q * RHS_base ... NO, this is wrong (can't multiply points)

        # Correct version: if a/b = c/d (scalars), then a*d = b*c
        # Here: ECDLP(LHS, RHS_base) = ECDLP(Q, G)
        # => ECDLP(LHS, RHS_base) * G = Q
        # => LHS (with base RHS_base) maps to Q (with base G)

        # We want to verify: is there scalar x such that x*RHS_base = LHS AND x*G = Q?

        # This is equivalent to: LHS and Q are "compatible" w.r.t bases RHS_base and G

        # The check: Q * ECDLP(RHS_base, G) = LHS
        # Or equivalently: ECDLP(Q*RHS_base_scalar, G) where RHS_base_scalar = ECDLP(RHS_base, G)

        # Since we CAN'T compute ECDLP directly, let's try:
        # If ECDLP(LHS, RHS_base) = ECDLP(Q, G) = x, then:
        # ECDLP(LHS, Q) = ECDLP(RHS_base, G) (cross ratio property)

        # Actually simplest check: LHS and Q determine x.
        # If x = ECDLP(LHS, RHS_base), then x*G should equal Q.
        # We can't compute x, but we can try small values or use structure.

        print(f"  Signs ({sign0}, {sign1}):")
        print(f"    LHS = {LHS}")
        print(f"    RHS_base = {RHS_base}")

print("\n=== Method 3: Direct verification for small x ===")
print("Checking if x might be small...")

# Check small x values
for x_test in range(1, 100000):
    if x_test % 10000 == 0:
        print(f"  Checked {x_test}...")
    if x_test * G == Q:
        print(f"*** FOUND x = {x_test} ***")
        break
else:
    print("x is not small (< 100000)")

print("\n=== Method 4: Use signature structure directly ===")

# From k_i = z / (s_i - x*r_i), and k_i*G has x-coord r_i:
# For each signature, we can set up:
# Let scalar_i = z / (s_i - x*r_i)
# Then (scalar_i * G).x_coord = r_i

# For signature 0:
# (z / (s_0 - x*r_0)) * G has x-coord r_0
# This is the point z*G scaled by 1/(s_0 - x*r_0)

# z*G is fixed. The scaling 1/(s_0 - x*r_0) determines the resulting point.
# For this point to have x-coord r_0, the scalar must be k_0 = ECDLP(R_0, G)

# So: z / (s_0 - x*r_0) = k_0 (for correct R_0 sign)
# => s_0 - x*r_0 = z / k_0
# => x = (s_0 - z/k_0) / r_0 = (s_0*k_0 - z) / (k_0*r_0)

# If we knew k_0, we could compute x directly!

# Now, k_0 = ECDLP(R_0, G). We can't compute this.
# But k_0 = h(str(cnt)) for some cnt.

# The attack: enumerate cnt, compute k_0 = h(str(cnt)), compute x, verify x*G = Q

print("\nEnumerating cnt to find k_0...")

r0, s0 = signatures[0]
r1, s1 = signatures[1]

for cnt in range(10000000):  # Try first 10M counter values
    if cnt % 1000000 == 0:
        print(f"  cnt = {cnt}...")

    k0 = h(str(cnt))

    # Compute x from k0
    # x = (s_0*k_0 - z) / (k_0*r_0)
    numerator = (s0 * k0 - z) % n
    denominator = (k0 * r0) % n

    if denominator == 0:
        continue

    x_candidate = (numerator * pow(int(denominator), -1, n)) % n

    # Verify: x*G = Q?
    if x_candidate * G == Q:
        print(f"\n*** FOUND! ***")
        print(f"cnt = {cnt}")
        print(f"k_0 = {k0}")
        print(f"x = {x_candidate}")

        # Decrypt the flag!
        print("\n=== Decrypting flag ===")

        # For the exchange, the counter was cnt_exchange
        # We need to figure out cnt_exchange from our data collection pattern

        # If we collected data as: sign 50 times then exchange
        # then cnt_exchange = cnt_0 + 50*(1 + h("a"))

        # If exchange was FIRST:
        # cnt_exchange = cnt_0 - 1 (before first sign)

        # Let me check both scenarios

        c_val = 1 + h("a")

        # Scenario 1: Exchange happened at cnt_0 - 1 (before signing)
        # This matches the original exploit (sign first, then exchange)
        # Actually in original data.py, exchange was at END

        # For data.py: 50 signs with "a", then exchange
        # So exchange counter = cnt_0 + 50*c_val

        cnt_exchange_end = (cnt + 50 * c_val) % (2**256)
        k_exchange_end = h(str(cnt_exchange_end))
        shared_end = k_exchange_end * Q

        key_end = sha256(long_to_bytes(int(shared_end[0]))).digest()[:16]
        iv_end = sha256(long_to_bytes(int(shared_end[1]))).digest()[:16]

        ct = bytes.fromhex(ct_hex)

        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad

        try:
            cipher = AES.new(key_end, AES.MODE_CBC, iv_end)
            pt = unpad(cipher.decrypt(ct), 16)
            print(f"Decrypted (exchange at end): {pt}")
        except Exception as e:
            print(f"Decryption failed (exchange at end): {e}")

        # Scenario 2: Exchange at beginning
        cnt_exchange_start = (cnt - 1) % (2**256)
        k_exchange_start = h(str(cnt_exchange_start))
        shared_start = k_exchange_start * Q

        key_start = sha256(long_to_bytes(int(shared_start[0]))).digest()[:16]
        iv_start = sha256(long_to_bytes(int(shared_start[1]))).digest()[:16]

        try:
            cipher2 = AES.new(key_start, AES.MODE_CBC, iv_start)
            pt2 = unpad(cipher2.decrypt(ct), 16)
            print(f"Decrypted (exchange at start): {pt2}")
        except Exception as e:
            print(f"Decryption failed (exchange at start): {e}")

        break
else:
    print("cnt not found in range [0, 10000000)")
    print("The counter might be larger, or there's a different attack vector.")
