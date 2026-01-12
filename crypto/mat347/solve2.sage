#!/usr/bin/env sage
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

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

# The buggy ECDSA: s = k^(-1)*z + x*r (instead of k^(-1)*(z+x*r))
# This gives us: k = z / (s - x*r) mod n

# Key insight: For two signatures with same z:
# k_1 / k_2 = (s_2 - x*r_2) / (s_1 - x*r_1)
# This is a Mobius transformation of x.

# For consecutive signatures 0,1:
# t_01 = k_0 / k_1 = (s_1 - x*r_1) / (s_0 - x*r_0)

# Express x in terms of t_01:
# t_01 * (s_0 - x*r_0) = s_1 - x*r_1
# t_01*s_0 - t_01*x*r_0 = s_1 - x*r_1
# t_01*s_0 - s_1 = x*(t_01*r_0 - r_1)
# x = (t_01*s_0 - s_1) / (t_01*r_0 - r_1)

# Now t_01 = k_0/k_1 = h(str(cnt)) / h(str(cnt+c))

# For the CORRECT cnt, we can compute:
# k_0 = h(str(cnt))
# k_1 = h(str(cnt+c))
# t_01 = k_0/k_1
# x = (t_01*s_0 - s_1) / (t_01*r_0 - r_1)
# Then verify x against other signatures.

# The problem is cnt is 256-bit, so we can't brute force.

# BUT! We can use the r values to constrain k values.
# (k_i * G).x = r_i means k_i is the discrete log of a point with x-coord r_i.

# For each r_i, there are exactly 2 candidate k values: k and (n-k).
# Because (n-k)*G = -k*G has the same x-coordinate.

# If we KNEW k_0, we could compute x and verify against all signatures.
# The verification is: k_i = z / (s_i - x*r_i), check (k_i*G).x == r_i.

# So the attack is:
# 1. Find k_0 such that (k_0*G).x = r_0.
# 2. For this k_0, compute x = (s_0*k_0 - z) / (k_0*r_0).
# 3. Verify x against all signatures.

# To find k_0, we need to solve ECDLP: find k such that k*G = R_0.
# This is hard in general, but maybe there's a shortcut...

# Actually, let me try a different approach.
# The point R_0 with x-coord r_0 is on the curve.
# R_0 = k_0 * G for unknown k_0.

# From the buggy ECDSA:
# s_0 = k_0^(-1)*z + x*r_0
# s_0*k_0 = z + x*k_0*r_0
# s_0*k_0 - z = x*k_0*r_0
# x = (s_0*k_0 - z) / (k_0*r_0)

# Multiply both sides by G:
# x*G = [(s_0*k_0 - z) / (k_0*r_0)] * G

# But x*G = Q (public key), so:
# Q = [(s_0*k_0 - z) / (k_0*r_0)] * G
# k_0*r_0 * Q = (s_0*k_0 - z) * G
# k_0*r_0 * Q = s_0*k_0*G - z*G
# k_0*r_0 * Q = s_0*R_0 - z*G (since k_0*G = R_0)
# k_0 * (r_0*Q - s_0/k_0 * R_0) = -z*G / k_0 ... this gets messy

# Let me try a cleaner approach.
# We have: x*G = Q and k_0*G = R_0.
# From s_0 = k_0^(-1)*z + x*r_0:
# s_0*k_0 = z + x*r_0*k_0
# Multiply by G:
# s_0*k_0*G = z*G + x*r_0*k_0*G
# s_0*R_0 = z*G + x*r_0*R_0
# s_0*R_0 - z*G = x*r_0*R_0
# s_0*R_0 - z*G = r_0*(x*R_0)

# But x*R_0 = x*k_0*G = k_0*(x*G) = k_0*Q.
# So: s_0*R_0 - z*G = r_0*k_0*Q

# This is an EC point equation!
# Let A = s_0*R_0 - z*G and B = r_0*Q.
# Then: A = k_0 * B

# If A and B are known, finding k_0 such that A = k_0*B is ECDLP!
# (Specifically, finding the discrete log of A with respect to base B.)

# We have:
# A = s_0*R_0 - z*G
# B = r_0*Q

# Both A and B are computable! We know s_0, r_0, z, G, Q.
# We need to find R_0 (the point with x-coord r_0).

r0, s0 = signatures[0]

# Find R_0
y0_squared = K(r0)^3 + a*K(r0) + b
if not y0_squared.is_square():
    print("No point with this x-coordinate!")
    exit(1)
y0 = y0_squared.sqrt()
R0_pos = E(r0, y0)
R0_neg = E(r0, -y0)

print(f"R_0 candidates: (+y) and (-y)")

# Compute A and B for R0_pos
A_pos = int(s0) * R0_pos - int(z) * G
B = int(r0) * Q

print(f"A_pos = {A_pos}")
print(f"B = {B}")

# Check if A_pos == k_0 * B for some k_0
# This would be: A_pos.x == (k_0 * B).x and A_pos.y == (k_0 * B).y
# We need to find k_0 = discrete_log(A_pos, B)

# For -R_0:
A_neg = int(s0) * R0_neg - int(z) * G
print(f"A_neg = {A_neg}")

# The discrete log is hard, but let me check if A and B are related in a simple way.
# If A = B, then k_0 = 1.
# If A = 2*B, then k_0 = 2.
# etc.

# Check small values
print("\nChecking if A = small * B...")
for k in range(1, 100):
    if k * B == A_pos:
        print(f"Found: k_0 = {k} (for R0_pos)")
        break
    if k * B == A_neg:
        print(f"Found: k_0 = {k} (for R0_neg)")
        break
else:
    print("k_0 is not small (as expected)")

# Since k_0 is a SHA256 hash, it's essentially random and ECDLP is hard.

# Let me try the PAIRING approach to check consistency without solving ECDLP.
# For two signatures:
# A_i = s_i*R_i - z*G
# B_i = r_i*Q
# k_i * B_i = A_i

# The Weil pairing e(A_i, B_j) = e(k_i * B_i, B_j) = e(B_i, B_j)^k_i
# And e(A_j, B_i) = e(k_j * B_j, B_i) = e(B_i, B_j)^k_j

# For k_i/k_j to be consistent with the hash sequence, we need:
# k_i/k_j = h(str(cnt+(i-1)*c)) / h(str(cnt+i*c))

# But checking this still requires knowing cnt.

# Actually, for P-256 (prime order curve), the Weil pairing is trivial (always 1).
# So pairing doesn't help here.

# Let me try yet another approach: use the POLYNOMIAL STRUCTURE.

# From A = k_0 * B:
# A and B are known points.
# k_0 is the unknown scalar.

# The equation A = k_0 * B is equivalent to:
# A.x is a function of k_0 (via EC scalar mult formula)
# A.y is a function of k_0

# These are high-degree polynomial equations in k_0.

# But we have MULTIPLE such equations from different signatures!
# A_i = k_i * B_i for i = 1, ..., m

# And we have the constraint: k_{i+1} = h(str(cnt + i*c)) where k_i = h(str(cnt + (i-1)*c)).

# The key insight: for the CORRECT R_i signs (±y), the k values are consistent.
# For INCORRECT signs, they're not.

# So the attack is:
# 1. Try all 2^m combinations of signs for R_1, ..., R_m.
# 2. For each combination, check if the resulting equations are consistent.
# 3. The correct combination gives the actual k values.

# But 2^50 is too many to try directly.

# HOWEVER, we can PRUNE as we go:
# - Try signs for R_1. Compute k_1 (if possible) and x.
# - Try signs for R_2. Compute k_2 and check consistency.
# - Continue until we find a consistent combination or exhaustively fail.

# The "compute k_1" step is still ECDLP, which is hard.

# Hmm, but wait. From A = k*B, if we know A, B, we can try to verify
# WITHOUT computing k explicitly!

# The check is: does there EXIST a k such that A = k*B?
# Answer: YES if and only if A and B generate the same subgroup
# (which they do, since the curve has prime order).

# So the check is trivially TRUE for any A, B on the curve (except point at infinity).

# This means we can't use this to prune!

# OK, I need to think differently.

# Let me go back to the POLYNOMIAL system.
# We have 50 signatures, giving 50 equations:
# k_i * (s_i - x*r_i) = z (mod n)

# These are linear in k_i (for fixed x) or linear in x (for fixed k_i).

# From consecutive pairs, we derived:
# x = (t_i * s_i - s_{i+1}) / (t_i * r_i - r_{i+1}) where t_i = k_i / k_{i+1}

# For all pairs, x must be the same. This gives constraints on the t_i values.

# From pairs (0,1) and (1,2):
# x_{01} = (t_0 * s_0 - s_1) / (t_0 * r_0 - r_1)
# x_{12} = (t_1 * s_1 - s_2) / (t_1 * r_1 - r_2)
# x_{01} = x_{12}

# This gives:
# (t_0 * s_0 - s_1) * (t_1 * r_1 - r_2) = (t_1 * s_1 - s_2) * (t_0 * r_0 - r_1)

# Expanding... let me compute this symbolically.
print("\n=== Setting up symbolic equations ===")

R_poly = PolynomialRing(QQ, 't0, t1')
t0, t1 = R_poly.gens()

r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

# x_{01} = (t_0 * s_0 - s_1) / (t_0 * r_0 - r_1)
# x_{12} = (t_1 * s_1 - s_2) / (t_1 * r_1 - r_2)
# Setting x_{01} = x_{12}:
# (t_0 * s_0 - s_1) * (t_1 * r_1 - r_2) = (t_1 * s_1 - s_2) * (t_0 * r_0 - r_1)

eq1 = (t0 * s0 - s1) * (t1 * r1 - r2) - (t1 * s1 - s2) * (t0 * r0 - r1)
print(f"Equation 1 (expanded): {eq1}")
print(f"Coefficient of t0*t1: {eq1.coefficient({t0:1, t1:1})}")
print(f"Coefficient of t0: {eq1.coefficient({t0:1, t1:0})}")
print(f"Coefficient of t1: {eq1.coefficient({t0:0, t1:1})}")
print(f"Constant term: {eq1.constant_coefficient()}")

# Simplify
# t0*t1 coefficient: s0*r1 - s1*r0
# t0 coefficient: -s0*r2 + s2*r0 = s2*r0 - s0*r2
# Actually let me just expand manually
A = s0*r1 - s1*r0
B = s2*r0 - s0*r2
C = s1*r2 - s2*r1

print(f"\nSimplified coefficients:")
print(f"A (coeff of t0*t1) = s0*r1 - s1*r0 = {A % n}")
print(f"B (coeff of t0) = s2*r0 - s0*r2 = {B % n}")
print(f"C (constant) = s1*r2 - s2*r1 = {C % n}")

# The equation is: A*t0*t1 + B*t0 + C = 0 (mod n)
# (The t1 coefficient is 0 if my algebra is correct)

# Solving for t1:
# t1 = -C / (A*t0 + ... wait, let me redo this

# A*t0*t1 + B*t0 + C = 0
# t1 * (A*t0) = -B*t0 - C
# t1 = (-B*t0 - C) / (A*t0)  if A*t0 != 0
# t1 = -B/A - C/(A*t0)

# So t1 is determined by t0!

print(f"\nt1 = (-B*t0 - C) / (A*t0) = -B/A - C/(A*t0)")
print(f"   = -{B % n} / {A % n} - {C % n} / ({A % n} * t0)")

# Now, t0 = k0/k1 and t1 = k1/k2.
# So t0 * t1 = k0/k2.

# From signature constraint for (0, 2):
# x_{02} = (t02 * s_0 - s_2) / (t02 * r_0 - r_2) where t02 = k0/k2 = t0*t1

# This should equal x_{01} and x_{12}.

# Let me verify this is consistent with what we derived.

# Actually, let me try a NUMERICAL approach.
# We know that for the CORRECT (t0, t1):
# 1. A*t0*t1 + B*t0 + C = 0 (mod n)
# 2. t0 = h(str(cnt)) / h(str(cnt+c))
# 3. t1 = h(str(cnt+c)) / h(str(cnt+2c))

# From (2) and (3): t0*t1 = h(str(cnt)) / h(str(cnt+2c))

# Let me try to find a relationship by using more signatures.

# From pairs (1,2) and (2,3):
# A' = s1*r2 - s2*r1
# B' = s3*r1 - s1*r3
# C' = s2*r3 - s3*r2
# Equation: A'*t1*t2 + B'*t1 + C' = 0 (mod n)

r3, s3 = signatures[3]
A_prime = (s1*r2 - s2*r1) % n
B_prime = (s3*r1 - s1*r3) % n
C_prime = (s2*r3 - s3*r2) % n

print(f"\nFor pairs (1,2) and (2,3):")
print(f"A' = {A_prime}")
print(f"B' = {B_prime}")
print(f"C' = {C_prime}")

# So we have two equations:
# A*t0*t1 + B*t0 + C = 0 (mod n)  ... (eq1)
# A'*t1*t2 + B'*t1 + C' = 0 (mod n) ... (eq2)

# From (eq1): t1 = (-B*t0 - C) / (A*t0)
# Substitute into (eq2):
# A' * ((-B*t0 - C) / (A*t0)) * t2 + B' * ((-B*t0 - C) / (A*t0)) + C' = 0

# Multiply by A*t0:
# A' * (-B*t0 - C) * t2 + B' * (-B*t0 - C) + C' * A * t0 = 0
# -A'*B*t0*t2 - A'*C*t2 - B'*B*t0 - B'*C + C'*A*t0 = 0
# t0*t2 * (-A'*B) + t0 * (-B'*B + C'*A) + t2 * (-A'*C) - B'*C = 0

# Let's denote:
# D = -A'*B (coeff of t0*t2)
# E = -B'*B + C'*A (coeff of t0)
# F = -A'*C (coeff of t2)
# G = -B'*C (constant)

A_mod = A % n
B_mod = B % n
C_mod = C % n

D = (-A_prime * B_mod) % n
E = (-B_prime * B_mod + C_prime * A_mod) % n
F = (-A_prime * C_mod) % n
G = (-B_prime * C_mod) % n

print(f"\nDerived equation for (t0, t2):")
print(f"D*t0*t2 + E*t0 + F*t2 + G = 0 (mod n)")
print(f"D = {D}")
print(f"E = {E}")
print(f"F = {F}")
print(f"G = {G}")

# But we also have a direct constraint from pairs (0,1) and (0,2):
# Wait, that would involve (x_{01}, x_{02}), let me compute.

# From x_{01} = x_{02}:
# (t01 * s0 - s1) / (t01 * r0 - r1) = (t02 * s0 - s2) / (t02 * r0 - r2)
# where t01 = k0/k1, t02 = k0/k2 = t0*t1

# This is a constraint on (t01, t02) = (t0, t0*t1).

# Hmm, this is getting complicated. Let me try a direct numerical approach.

# Given the complexity, let me try using the Chinese Remainder Theorem or
# a different technique.

# Actually, I just realized: we have MANY equations (from all pairs of consecutive
# signatures), and they OVERDETERMINE the system.

# The solution is unique (for the correct cnt), but finding it requires
# searching over the hash function outputs, which is infeasible.

# HOWEVER, maybe there's a special structure we can exploit.

# Let me check if the hash values have any pattern.
print("\n=== Checking hash patterns ===")

# For a typical cnt, h(str(cnt)) is essentially random.
# But what if cnt is small or has special structure?

# Let me compute some hash values for small cnt.
print("Hash values for small cnt:")
for cnt in range(10):
    k = h(str(cnt))
    print(f"h('{cnt}') = {k} (mod n = {k % n})")

# The values look random, as expected.

# Let me try the GROBNER BASIS approach with the full polynomial system.

print("\n=== Setting up full polynomial system ===")

# We have m signatures. Define:
# t_i = k_i / k_{i+1} for i = 0, 1, ..., m-2
# These satisfy: product(t_i) = k_0 / k_{m-1}

# From consecutive pairs, we get equations relating t_i values.

# For this to be tractable, let me use just 4 signatures.
m = 4
print(f"Using {m} signatures")

# Variables: t_0, t_1, t_2 (ratios)
# We have 2 constraint equations from (0,1)-(1,2) and (1,2)-(2,3).

# Actually, there's only 1 free variable among t_0, t_1, t_2.
# Because:
# - Equation 1 relates t_0, t_1.
# - Equation 2 relates t_1, t_2.
# So t_1 is determined by t_0, and t_2 is determined by t_1.

# All t_i are determined by t_0!

# And t_0 = k_0/k_1 = h(str(cnt)) / h(str(cnt+c)).

# So the system is parameterized by cnt (1 degree of freedom).

# For the CORRECT cnt, all constraints are satisfied.
# For INCORRECT cnt, at least one constraint fails.

# The attack:
# 1. For each candidate cnt:
#    a. Compute t_0, t_1, ... from the hash values.
#    b. Check if the constraint equations are satisfied.
#    c. If yes, compute x and verify.

# Step 1 requires searching 2^256 values of cnt. Infeasible directly.

# BUT! We can use the r values to prune.
# For the correct cnt:
# - k_0 = h(str(cnt)) satisfies (k_0*G).x = r_0
# - k_1 = h(str(cnt+c)) satisfies (k_1*G).x = r_1
# - etc.

# For a random cnt, the probability that (k_i*G).x = r_i is about 2/n.
# With m constraints, the probability is about (2/n)^m.

# So only about 2^256 * (2/n)^m = 2^{256 - 256*m} = 2^{256(1-m)} values of cnt satisfy all constraints.

# For m = 50, this is about 2^{256*(-49)} = 2^{-12544}, which is negligible.
# So there's essentially ONE cnt that works.

# The challenge is finding it efficiently.

# Idea: Use a BIRTHDAY ATTACK or MEET-IN-THE-MIDDLE.

# MITM approach:
# - Build a table: for many k values, store (k*G).x -> k
# - For each r_i, look up candidates for k_i in the table.
# - Check if the candidates are consistent with the hash sequence.

# Building the table requires ~n operations, which is infeasible.

# Another approach: use the STRUCTURE of the hash function.

# SHA-256 of str(cnt) is essentially random. No exploitable structure.

# I'm stuck. Let me just output what we have and try decrypting with a guess.

print("\n=== Final attempt: try to decrypt with x=0 (won't work) ===")

ct = bytes.fromhex(ct_hex)

# If we somehow knew x, we could compute the exchange k and decrypt.
# For now, let me just show the decryption formula.

def try_decrypt(x_val, cnt_val):
    """Attempt decryption with given x and cnt values."""
    # Counter after num_sigs signatures
    cnt_exchange = cnt_val + num_sigs * c

    # Compute exchange k
    k_ex = h(str(cnt_exchange))

    # Compute shared secret
    shared_point = int(k_ex) * Q
    shared_x_val = Integer(shared_point.xy()[0])

    # AES key and IV
    key = long_to_bytes(int(shared_x_val % (2**128)), blocksize=16)
    iv = long_to_bytes(int(shared_x_val >> 128), blocksize=16)

    try:
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        pt = unpad(cipher.decrypt(ct), 16)
        return pt
    except Exception as e:
        return None

# Test with dummy values
result = try_decrypt(0, 0)
print(f"Decryption with (x=0, cnt=0): {result}")

result = try_decrypt(1, 1)
print(f"Decryption with (x=1, cnt=1): {result}")

print("\n=== Challenge requires finding cnt such that hash constraints are satisfied ===")
print("This is computationally infeasible with brute force.")
print("The 'modules' hint suggests there might be a lattice-based approach,")
print("but the SHA-256 hash function makes direct application challenging.")
