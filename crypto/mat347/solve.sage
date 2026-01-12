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

print(f"Number of signatures: {len(signatures)}")
print(f"z = {z}")
print(f"c = {c}")

# The buggy ECDSA formula: s = k^(-1)*z + x*r (mod n)
# So: k = z * (s - x*r)^(-1) (mod n)
#
# For the correct x, k_i must satisfy (k_i * G).x == r_i
#
# Key insight: From two consecutive signatures:
# k_1 / k_2 = (s_2 - x*r_2) / (s_1 - x*r_1)
# => x = (t*s_1 - s_2) / (t*r_1 - r_2) where t = k_1/k_2
#
# But t = h(str(cnt)) / h(str(cnt+c)) for unknown cnt

# Let's try to find x using the algebraic relationship
# From: k_i * (s_i - x*r_i) = z for all i
# We have: k_1*(s_1 - x*r_1) = k_2*(s_2 - x*r_2) = ... = z

# Approach: Use resultants to eliminate variables
# From pairs (1,2) and (2,3):
# k_1*(s_1 - x*r_1) = k_2*(s_2 - x*r_2)
# k_2*(s_2 - x*r_2) = k_3*(s_3 - x*r_3)
#
# Let t_1 = k_1/k_2, t_2 = k_2/k_3
# x_12 = (t_1*s_1 - s_2) / (t_1*r_1 - r_2)
# x_23 = (t_2*s_2 - s_3) / (t_2*r_2 - r_3)
#
# For correct values: x_12 = x_23

# But we also know: t_1*t_2 = k_1/k_3
# And more importantly: t_i = h(str(cnt+(i-1)*c)) / h(str(cnt+i*c))

# Let me try a different approach: use the fact that we can verify x
# by checking if (k_i * G).x == r_i

# Actually, let's observe something important:
# From the buggy formula, we can express k in terms of x:
# k_i = z * inverse_mod(s_i - x*r_i, n)
#
# For verification: (k_i * G).x should equal r_i

# We can set up equations in terms of x alone!
# For each pair of signatures:
# k_1 * (s_1 - x*r_1) = k_2 * (s_2 - x*r_2)

# Since k_1*G = R_1 and k_2*G = R_2 are known (from r values),
# we have k_1 = dlog(R_1) and k_2 = dlog(R_2)
# But computing discrete logs is hard...

# UNLESS we use the relationship between R_1 and R_2!
# k_1/k_2 = dlog(R_1)/dlog(R_2) where R_1 = k_1*G, R_2 = k_2*G
# So if R_1 = (k_1/k_2)*R_2, we can find k_1/k_2 by solving R_1 = t*R_2

# Actually, R_1 = t*R_2 is the ECDLP: find t such that R_1 = t*R_2
# This is hard in general, BUT:
# We know that t = k_1/k_2 = h(str(cnt))/h(str(cnt+c)) for some cnt

# Here's a key idea: what if we try to find cnt by meeting in the middle?
# For m signatures, we have m constraints on cnt.
# Each constraint says: (h(str(cnt+(i-1)*c)) * G).x = r_i

# This is a PREIMAGE problem: find cnt such that the hash-based nonce
# gives the correct r values.

# Since this is computationally infeasible for random cnt,
# there must be some special structure we can exploit.

# Let me try the LATTICE approach for ECDSA.
# For buggy ECDSA: s = k^(-1)*z + x*r
# => s - x*r = k^(-1)*z
# => k*(s - x*r) = z
# => k = z/(s - x*r)

# If we multiply out:
# k*s - k*x*r = z
# k*s = z + k*x*r

# This is BILINEAR in (k, x) but we have multiple unknowns.

# Let me try a direct approach: iterate over small cnt values (won't work for random cnt)
# But let me at least verify the math works

print("\nVerifying math with first signature...")
r0, s0 = signatures[0]
print(f"r_0 = {r0}")
print(f"s_0 = {s0}")

# Find y-coordinate for point with x = r0
y_squared = K(r0)^3 + a*K(r0) + b
if y_squared.is_square():
    y0 = y_squared.sqrt()
    R0_pos = E(r0, y0)
    R0_neg = E(r0, -y0)
    print(f"R_0 = k_0 * G can be ({r0}, ±{y0})")
else:
    print(f"No point with x = {r0}")
    exit(1)

# Now let's try a meet-in-the-middle style attack
# We want to find x such that for all signatures:
# k_i = z * (s_i - x*r_i)^(-1) mod n
# AND (k_i * G).x = r_i

# Actually, here's the key insight for the lattice attack!
# From k_i*(s_i - x*r_i) = z and k_{i+1}*(s_{i+1} - x*r_{i+1}) = z:
# k_i*(s_i - x*r_i) = k_{i+1}*(s_{i+1} - x*r_{i+1})
#
# Cross-multiplying and rearranging:
# k_i*s_i - k_{i+1}*s_{i+1} = x*(k_i*r_i - k_{i+1}*r_{i+1})
#
# If we knew k_i/k_{i+1}, we could solve for x.
# But k_i/k_{i+1} = h(str(cnt+(i-1)*c))/h(str(cnt+i*c))

# Here's a new idea: let's use GROEBNER BASES
# We have polynomial equations in x and the k values.

# From signatures, define polynomials:
# f_i = k_i * (s_i - x*r_i) - z = 0 (in F_n[x, k_1, k_2, ...])

# We also have "hidden" constraints: k_i are hash outputs.
# But we can't express hash constraints polynomially.

# HOWEVER, we can use the CONSISTENCY constraint:
# All f_i = 0 must have the SAME x solution.

# From f_1 = 0 and f_2 = 0:
# k_1*(s_1 - x*r_1) = k_2*(s_2 - x*r_2)
# Viewing as polynomial in x: (k_2*r_2 - k_1*r_1)*x = k_2*s_2 - k_1*s_1
# x = (k_2*s_2 - k_1*s_1)/(k_2*r_2 - k_1*r_1)

# Similarly from f_2 = 0 and f_3 = 0:
# x = (k_3*s_3 - k_2*s_2)/(k_3*r_3 - k_2*r_2)

# Equating:
# (k_2*s_2 - k_1*s_1)/(k_2*r_2 - k_1*r_1) = (k_3*s_3 - k_2*s_2)/(k_3*r_3 - k_2*r_2)
# Cross-multiplying:
# (k_2*s_2 - k_1*s_1)*(k_3*r_3 - k_2*r_2) = (k_3*s_3 - k_2*s_2)*(k_2*r_2 - k_1*r_1)

# This is a polynomial in k_1, k_2, k_3. With more signatures, we get more equations.

# But k_i are not independent - they're determined by cnt.
# k_i = h(str(cnt + (i-1)*c))

# Let me try to exploit the structure differently.
# The hash function essentially maps cnt to a sequence of k values.
# For the correct cnt, all k values are determined.

# The attack: use the r values as "fingerprints" of the k values.
# Two k values give the same r iff they differ by ± the ECDLP of one over the other.

# Actually, let me just try to verify if I can recover x using a known k value
# (to test the math).

print("\nLet's try finding x assuming we know the first nonce k_0...")
# If we knew k_0, we could compute: x = (s_0 - k_0^(-1)*z) * r_0^(-1) mod n

# Actually from the buggy formula: s = k^(-1)*z + x*r
# => x = (s - k^(-1)*z) / r = (s*k - z) / (k*r) mod n

# Let's see if there's a relationship we can exploit through the EC structure.

# Compute the points R_i for all signatures
Rs = []
for r, s in signatures:
    y_squared = K(r)^3 + a*K(r) + b
    if y_squared.is_square():
        y = y_squared.sqrt()
        Rs.append((E(r, y), E(r, -y)))
    else:
        print(f"No point with x = {r}")
        Rs.append(None)

print(f"Found {len([R for R in Rs if R is not None])} valid points")

# Here's the key mathematical relationship:
# k_i * G = R_i (one of two choices for sign of y)
# k_i = z / (s_i - x*r_i) mod n
#
# So: [z / (s_i - x*r_i)] * G = R_i
# => z * G = (s_i - x*r_i) * R_i
# => z*G = s_i*R_i - x*r_i*R_i
# => z*G + x*r_i*R_i = s_i*R_i
# => x * (r_i*R_i) = s_i*R_i - z*G

# This is LINEAR in x (as a scalar)!
# x * (r_i*R_i) = s_i*R_i - z*G
# If we can find the ECDLP of (s_i*R_i - z*G) with respect to (r_i*R_i), we get x!

# But ECDLP is hard in general.

# HOWEVER, we have multiple such equations, one for each signature.
# Maybe we can use the REDUNDANCY to find x without solving ECDLP directly?

# From two signatures with R_i and R_j:
# x * r_i * R_i = s_i * R_i - z * G
# x * r_j * R_j = s_j * R_j - z * G

# Subtracting:
# x * (r_i * R_i - r_j * R_j) = s_i * R_i - s_j * R_j

# So: x = (s_i * R_i - s_j * R_j) / (r_i * R_i - r_j * R_j)  [as EC points!]

# Wait, this is ECDLP again: find x such that A = x * B
# where A = s_i*R_i - s_j*R_j and B = r_i*R_i - r_j*R_j.

# ECDLP is hard, unless A and B are related in a special way.

# Hmm, let me think about this differently.
# We have: x * r_i * R_i = s_i * R_i - z * G for all i

# Let's compute A_i = s_i * R_i - z * G and B_i = r_i * R_i for several i.
# Then x * B_i = A_i for all i.

# This means: A_1/B_1 = A_2/B_2 = ... = x  (where division is ECDLP)

# For correct R_i choices (correct sign of y), this holds.
# For incorrect R_i choices, it doesn't hold.

# So the attack is:
# 1. For each choice of signs (±y) for R_i:
#    a. Compute A_i = s_i * R_i - z * G and B_i = r_i * R_i
#    b. Check if A_i/B_i is consistent for all i (i.e., there exists x such that A_i = x*B_i for all i)
#    c. If consistent, we found the correct signs and can extract x.

# Checking consistency: A_1/B_1 = A_2/B_2 iff A_1*B_2 - A_2*B_1 = O (point at infinity)
# Wait no, that's not right for EC points...

# Actually, A/B in EC means find t such that A = t*B. This is ECDLP.

# But we can check consistency WITHOUT solving ECDLP!
# A_1 = x*B_1 and A_2 = x*B_2 implies A_1*some_scalar = A_2*some_other_scalar?

# Hmm, in EC arithmetic: if A = x*B, then any scalar multiple a*A = a*x*B.
# Comparing A_1 = x*B_1 and A_2 = x*B_2:
# A_1 = x*B_1
# A_2 = x*B_2
# So: A_1 * B_2_dlog = x * B_1 * B_2_dlog = x * B_2 * B_1_dlog
# where dlog means discrete log with respect to G.

# This is getting complicated. Let me try a different approach.

# Actually, I realize we can use the Weil or Tate pairing to check consistency!
# e(A_1, B_2) = e(x*B_1, B_2) = e(B_1, B_2)^x
# e(A_2, B_1) = e(x*B_2, B_1) = e(B_1, B_2)^x
# So e(A_1, B_2) = e(A_2, B_1)!

# Let me try this approach.
print("\nTrying pairing-based consistency check...")

# For P-256, we can use the Weil pairing (but it's in a big field).
# Actually, for a prime-order curve like P-256, the Weil pairing is degenerate
# (always 1 for points in the same subgroup).

# So that approach won't work directly.

# Let me try yet another approach: use the RELATIONSHIPS between R values.
# We know that k_1, k_2, ... are consecutive hash outputs.
# So k_{i+1} = h(str(cnt + i*c)) where k_i = h(str(cnt + (i-1)*c)).

# The DIFFERENCE k_{i+1} - k_i is determined by the hash function.
# But we can't easily compute this difference without knowing cnt.

# However, we can use the EC structure!
# R_i = k_i * G
# R_{i+1} = k_{i+1} * G
# So R_{i+1} - R_i = (k_{i+1} - k_i) * G

# The point R_{i+1} - R_i is some multiple of G.
# If we knew this multiple (k_{i+1} - k_i), we could derive constraints.

# But k_{i+1} - k_i = h(str(cnt + i*c)) - h(str(cnt + (i-1)*c)) depends on cnt.

# This seems circular again.

# Let me try a COMPLETELY different approach: use the fact that we can
# do many signatures and exchanges.

# What if we collect MORE data and look for patterns?
# Or what if there's a way to CANCEL OUT the hash function?

# Actually, here's a thought: what if we use the fact that
# z = h("a") and c = 1 + h("a") = 1 + z?

# So c = 1 + z. This might be exploitable!

print(f"\nInteresting: c = {c} = 1 + z = 1 + {z}")
print(f"c - 1 = z")

# So the counter increments by (1 + h(m)) = (1 + z) each time.
# And z = h(m) is also the hash used in signing.

# From k_i * (s_i - x*r_i) = z:
# k_i * s_i - k_i * x * r_i = z
# k_i * s_i = z + k_i * x * r_i
# k_i = z / (s_i - x*r_i)

# Now, the counter after signature i is: cnt + i*(1 + z)
# The nonce for signature i+1 is: k_{i+1} = h(str(cnt + i*(1+z)))

# Hmm, still depends on cnt.

# OK let me just try a numerical approach: verify if we can find x
# by checking against R_i values.

print("\nSetting up verification function...")

def verify_x(x_guess, signatures, z, G, E, n, verbose=False):
    """Check if x_guess is consistent with all signatures."""
    for i, (r, s) in enumerate(signatures):
        # Compute k = z / (s - x*r) mod n
        denom = (s - x_guess * r) % n
        if denom == 0:
            if verbose:
                print(f"  Sig {i}: denom = 0")
            return False
        k = (z * pow(int(denom), -1, n)) % n

        # Compute k*G and check x-coordinate
        R = int(k) * G
        if int(R.xy()[0]) != r:
            if verbose:
                print(f"  Sig {i}: R.x = {int(R.xy()[0])} != {r}")
            return False
    return True

# Now, how do we find x?
# We can't brute force 256 bits.

# But here's an idea: use the LATTICE to find x!
# The key is that x and the k values satisfy a linear-ish relationship.

# From k_i * (s_i - x*r_i) = z:
# k_i * s_i - k_i * x * r_i - z = 0 (mod n)

# This is BILINEAR in (k_i, x), but if we think of k_i as determined by cnt,
# it's really a function of (cnt, x).

# For the lattice, let's use a different formulation.
# We have 50 signatures. Each gives us:
# k_i = z / (s_i - x*r_i) mod n

# The k_i values must satisfy: k_i = h(str(cnt + (i-1)*c))

# The constraints are:
# 1. k_i = z * (s_i - x*r_i)^(-1) mod n
# 2. k_i = h(str(cnt + (i-1)*c)) for unknown cnt

# From constraint 1, if we knew x, we could compute all k_i.
# From constraint 2, if we knew cnt, we could compute all k_i.
# And the k_i values must match!

# Here's the ATTACK:
# For each candidate cnt in some range:
#   Compute k_i = h(str(cnt + (i-1)*c)) for all i
#   Compute x from first signature: x = (s - k^(-1)*z) * r^(-1) mod n
#   Verify x against all other signatures

# This requires searching over cnt, which is 256 bits. But maybe cnt is small?

# Actually, looking at the challenge description: it's a CTF challenge,
# so there might be a special structure that makes cnt small or guessable.

# Let me also try: use the PUBLIC KEY to constrain x!
# Q = x * G
# We know Q = (Qx, Qy).
# So x is the discrete log of Q with respect to G, which is the ECDLP.

# But wait, we can use the relationship between x and the signatures!
# From the buggy formula and knowing Q:
# k_i * (s_i - x*r_i) = z
# k_i * G = R_i (where R_i.x = r_i)
# x * G = Q

# So: k_i * s_i * G - k_i * x * r_i * G = z * G
# s_i * R_i - r_i * x * R_i = z * G
# s_i * R_i - r_i * k_i * Q = z * G   [since x*G = Q and k_i*R_i = k_i*k_i*G = ...]

# Hmm, that's not quite right. Let me redo this.
# k_i * G = R_i means k_i is the dlog of R_i.
# x * G = Q means x is the dlog of Q.
# k_i * (s_i - x*r_i) = z

# Multiply both sides by G:
# k_i * G * (s_i - x*r_i) doesn't make sense (can't multiply point by scalar twice like this).

# Let me think differently.
# We have:
# R_i = k_i * G
# Q = x * G
# k_i * (s_i - x * r_i) = z (mod n)

# From the third equation: k_i * s_i - k_i * x * r_i = z (mod n)
# Multiply by G (scalar mult):
# (k_i * s_i) * G - (k_i * x * r_i) * G = z * G
# s_i * R_i - r_i * (k_i * x) * G = z * G
# s_i * R_i - r_i * k_i * (x * G) = z * G
# s_i * R_i - r_i * k_i * Q = z * G

# Rearranging:
# s_i * R_i - z * G = r_i * k_i * Q

# Hmm, this still involves k_i which we don't know.

# But we can eliminate k_i between two signatures!
# s_1 * R_1 - z * G = r_1 * k_1 * Q  ... (eq1)
# s_2 * R_2 - z * G = r_2 * k_2 * Q  ... (eq2)

# From (eq1): k_1 * Q = (s_1 * R_1 - z * G) / r_1  [scalar division]
# From (eq2): k_2 * Q = (s_2 * R_2 - z * G) / r_2

# Now, k_1/k_2 = h(str(cnt)) / h(str(cnt+c)) for unknown cnt.
# And k_1 * Q / (k_2 * Q) = k_1/k_2 (as scalars).

# So: [(s_1 * R_1 - z * G) / r_1] / [(s_2 * R_2 - z * G) / r_2] = k_1/k_2

# The LHS involves EC point operations, and the "division" is really dlog.
# Let A_1 = (s_1 * R_1 - z * G) / r_1 = (1/r_1) * (s_1 * R_1 - z * G)
#     A_2 = (s_2 * R_2 - z * G) / r_2 = (1/r_2) * (s_2 * R_2 - z * G)
# where 1/r_i is computed mod n.

# Then A_1 / A_2 = k_1 / k_2 (as dlog ratio).
# And A_1 = k_1 * Q, A_2 = k_2 * Q.

# So A_1 / A_2 = k_1/k_2 means finding the scalar t such that A_1 = t * A_2.

# This is ECDLP of A_1 with respect to A_2.

# ECDLP is hard in general. But maybe there's a way to exploit the structure?

# Actually, I realize we might be able to use the SMALL SUBGROUP attack or
# POHLIG-HELLMAN if the curve order has small factors. But P-256 has prime order,
# so that won't work.

# Let me try a COMPLETELY different approach: use Z3 or SMT solvers to find x.

# Actually, the challenge says "modules" which might hint at COPPERSMITH'S METHOD
# for finding small roots of polynomials modulo n.

# From k_i * (s_i - x * r_i) = z (mod n):
# k_i * s_i - k_i * x * r_i - z = 0 (mod n)

# If k_i is treated as a parameter, this is LINEAR in x.
# But k_i depends on the unknown cnt.

# Hmm, what if we use the BIVARIATE Coppersmith method?
# We have a polynomial in (cnt, x) that equals 0 mod n.

# But the hash function makes this non-polynomial.

# OK let me just try a simple attack: assume cnt is small and search.

print("\nTrying small cnt values...")

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def try_cnt(cnt, signatures, z, c, G, n, verbose=False):
    """Given cnt, compute k values and check if they're consistent."""
    # Compute k values from cnt
    k_values = []
    for i in range(len(signatures)):
        k = h(str(cnt + i*c))
        k_values.append(k)

    # Use first signature to compute x
    r0, s0 = signatures[0]
    k0 = k_values[0]
    # From s = k^(-1)*z + x*r:
    # x = (s - k^(-1)*z) / r = (s*k - z) * (k*r)^(-1) mod n
    x = ((s0 * k0 - z) * pow(int(k0 * r0), -1, n)) % n

    if verbose:
        print(f"cnt={cnt}, x={x}")

    # Verify against all signatures
    for i, (r, s) in enumerate(signatures):
        k = k_values[i]
        # Check: s = k^(-1)*z + x*r mod n?
        expected_s = (pow(int(k), -1, n) * z + x * r) % n
        if expected_s != s:
            if verbose:
                print(f"  Sig {i}: expected s={expected_s}, got s={s}")
            return None

    return x

# Try small cnt values (unlikely to work but let's try)
for cnt in range(0, 1000):
    x = try_cnt(cnt, signatures, z, c, G, n)
    if x is not None:
        print(f"FOUND! cnt={cnt}, x={x}")
        break
else:
    print("No small cnt found in range [0, 1000)")

# Since brute force won't work for large cnt, let me try a different approach.
#
# KEY INSIGHT: The problem gives us 670 queries. We used 50 signatures.
# Maybe we need to use more signatures, or use exchanges strategically?
#
# Actually, let me look at the LATTICE approach more carefully.
#
# Hidden Number Problem (HNP):
# Given t_i, u_i such that |x * t_i - u_i| < n/2^(l) (mod n) for unknown x,
# find x using LLL.
#
# For buggy ECDSA: s_i = k_i^(-1) * z + x * r_i (mod n)
# => x * r_i = s_i - k_i^(-1) * z (mod n)
# => x = (s_i - k_i^(-1) * z) * r_i^(-1) (mod n)
#
# If we knew k_i, we could compute x directly!
# But k_i = h(str(cnt + (i-1)*c)), which depends on cnt.
#
# However, we know that x is the SAME for all signatures.
# So: (s_1 - k_1^(-1)*z) * r_1^(-1) = (s_2 - k_2^(-1)*z) * r_2^(-1) (mod n)
#
# Cross-multiplying and rearranging:
# (s_1 - k_1^(-1)*z) * r_2 = (s_2 - k_2^(-1)*z) * r_1 (mod n)
# s_1 * r_2 - k_1^(-1)*z * r_2 = s_2 * r_1 - k_2^(-1)*z * r_1
# s_1 * r_2 - s_2 * r_1 = k_1^(-1)*z * r_2 - k_2^(-1)*z * r_1
# s_1 * r_2 - s_2 * r_1 = z * (k_1^(-1) * r_2 - k_2^(-1) * r_1)
#
# Let A = s_1 * r_2 - s_2 * r_1 (known)
# Let B = k_1^(-1) * r_2 - k_2^(-1) * r_1 (unknown, depends on k_1, k_2)
# Then A = z * B (mod n)
#
# So B = A * z^(-1) (mod n), which is KNOWN!
# B = k_1^(-1) * r_2 - k_2^(-1) * r_1
#
# This gives us a constraint on k_1 and k_2!
# k_2 * r_2 - k_1 * r_1 = k_1 * k_2 * B (mod n)

# Hmm, this is getting complicated. Let me just compute B and see.

print("\nComputing constraint B for first two signatures...")
r0, s0 = signatures[0]
r1, s1 = signatures[1]

A = (s0 * r1 - s1 * r0) % n
B = (A * pow(int(z), -1, n)) % n
print(f"A = s0*r1 - s1*r0 = {A}")
print(f"B = A/z = {B}")

# Constraint: k_0^(-1) * r_1 - k_1^(-1) * r_0 = B (mod n)
# => r_1 / k_0 - r_0 / k_1 = B (mod n)
# => k_1 * r_1 - k_0 * r_0 = k_0 * k_1 * B (mod n)

# This is ONE equation in TWO unknowns (k_0, k_1).
# With more signatures, we get more equations.

# From signatures 1, 2:
# k_1 * r_2 - k_0 * r_1 = k_0 * k_1 * B_01 (mod n)
# wait I think I made an indexing error. Let me redo.

# From signatures i, j:
# s_i * r_j - s_j * r_i = z * (k_i^(-1) * r_j - k_j^(-1) * r_i) (mod n)
# Define A_ij = s_i * r_j - s_j * r_i
# Then: A_ij = z * (k_i^(-1) * r_j - k_j^(-1) * r_i)
# => A_ij / z = k_i^(-1) * r_j - k_j^(-1) * r_i
# Multiply by k_i * k_j:
# (A_ij / z) * k_i * k_j = k_j * r_j - k_i * r_i

# Let C_ij = A_ij / z (mod n). Then:
# C_ij * k_i * k_j = k_j * r_j - k_i * r_i (mod n)
# C_ij * k_i * k_j + k_i * r_i - k_j * r_j = 0 (mod n)
# k_i * (C_ij * k_j + r_i) = k_j * r_j (mod n)

# Hmm, still nonlinear in k_i, k_j.

# Let me try a different formulation.
# From k_i * (s_i - x*r_i) = z:
# k_i * s_i - k_i * x * r_i = z
#
# Sum over i:
# sum(k_i * s_i) - x * sum(k_i * r_i) = m * z (for m signatures)
# sum(k_i * s_i) = m * z + x * sum(k_i * r_i)

# This is ONE equation in many unknowns (all k_i plus x).
# Not directly useful.

# Product over i:
# prod(k_i) * prod(s_i - x*r_i) = z^m
#
# If we could factor out prod(k_i), we'd get a polynomial in x alone.
# prod(s_i - x*r_i) = z^m / prod(k_i)

# But we don't know prod(k_i).

# However! prod(k_i) = prod(h(str(cnt + (i-1)*c))) for i=1 to m.
# This is a FIXED value once cnt is fixed.

# So: prod(s_i - x*r_i) = z^m / K (mod n) where K = prod(k_i) is unknown.

# Let P(x) = prod(s_i - x*r_i) (mod n). This is a polynomial of degree m in x.
# We have: P(x) = z^m / K (mod n)

# For the correct x, P(x) evaluates to z^m / K.
# For incorrect x, P(x) evaluates to something else.

# Can we use this? If we knew K, we could solve P(x) = z^m / K.
# But we don't know K.

# However, if we have TWO DIFFERENT messages with the same k sequence...
# No, different messages give different z values and different c increments.

# Hmm, let me think about this differently.

# Actually, I realize that the problem might have a simpler solution.
# Let me look at the structure again.

# The counter increments by c = 1 + h(m) for each signature.
# For message "a", c = 1 + h("a") = 1 + z (since z = h("a")).

# So after 50 signatures, the counter is at cnt_50 = cnt_0 + 50*c = cnt_0 + 50*(1+z).
# The exchange uses k = h(str(cnt_50)) to encrypt.

# If we could find cnt_0, we could compute:
# k_exchange = h(str(cnt_0 + 50*(1+z)))
# And then decrypt the flag using k_exchange * Q.

# To find cnt_0, we need to solve for it given the signatures.
# Each signature gives us (r_i, s_i) where r_i = (h(str(cnt_0 + (i-1)*c)) * G).x.

# For a random cnt_0, the probability that r_i matches is about 1/n.
# With 50 signatures, the probability is about 1/n^50, which is negligible.

# So there's essentially ONE cnt_0 that works.

# The challenge is FINDING this cnt_0.

# One approach: use the r values to create a "fingerprint" of the cnt sequence.
# Then search for cnt_0 by matching fingerprints.

# But with 256-bit cnt_0, direct search is infeasible.

# Let me check if there's a special relationship between r values that
# could help narrow down cnt_0.

print("\nAnalyzing r values...")
r_values = [r for r, s in signatures]
print(f"First 5 r values: {r_values[:5]}")

# Check if r values have any special pattern
# (unlikely but worth checking)
for i in range(len(r_values)-1):
    diff = (r_values[i+1] - r_values[i]) % n
    if diff < 1000 or diff > n - 1000:
        print(f"Small diff at {i}: {diff if diff < 1000 else diff - n}")

# No obvious pattern, as expected.

# Let me try a LATTICE approach to find x and k values simultaneously.
# Set up a lattice where short vectors correspond to valid solutions.

# From k_i * (s_i - x*r_i) = z:
# k_i * s_i - k_i * x * r_i - z = 0 (mod n)
# k_i * s_i - x * (k_i * r_i) = z (mod n)

# For two consecutive signatures:
# k_1 * s_1 - x * k_1 * r_1 = z
# k_2 * s_2 - x * k_2 * r_2 = z

# Subtracting:
# k_1 * s_1 - k_2 * s_2 = x * (k_1 * r_1 - k_2 * r_2)
# x = (k_1 * s_1 - k_2 * s_2) / (k_1 * r_1 - k_2 * r_2)

# Now, k_1 = h(str(cnt)) and k_2 = h(str(cnt + c)).
# Let's parameterize by t = k_1/k_2:
# x = (t * s_1 - s_2) / (t * r_1 - r_2)

# x is a Mobius transformation of t!

# For different pairs, we get different Mobius transformations.
# x_12(t_1) = (t_1 * s_1 - s_2) / (t_1 * r_1 - r_2)
# x_23(t_2) = (t_2 * s_2 - s_3) / (t_2 * r_2 - r_3)

# For the correct t values, x_12 = x_23.

# Setting equal and cross-multiplying:
# (t_1 * s_1 - s_2) * (t_2 * r_2 - r_3) = (t_2 * s_2 - s_3) * (t_1 * r_1 - r_2)

# Expanding:
# t_1*s_1*t_2*r_2 - t_1*s_1*r_3 - s_2*t_2*r_2 + s_2*r_3
# = t_2*s_2*t_1*r_1 - t_2*s_2*r_2 - s_3*t_1*r_1 + s_3*r_2

# t_1*t_2*(s_1*r_2 - s_2*r_1) - t_1*(s_1*r_3 - s_3*r_1) - t_2*(s_2*r_2 - s_2*r_2) + (s_2*r_3 - s_3*r_2) = 0

# Wait, I need to be more careful. Let me expand again.
# LHS: t_1*t_2*s_1*r_2 - t_1*s_1*r_3 - t_2*s_2*r_2 + s_2*r_3
# RHS: t_1*t_2*s_2*r_1 - t_2*s_2*r_2 - t_1*s_3*r_1 + s_3*r_2

# Moving all to LHS:
# t_1*t_2*s_1*r_2 - t_1*s_1*r_3 - t_2*s_2*r_2 + s_2*r_3 - t_1*t_2*s_2*r_1 + t_2*s_2*r_2 + t_1*s_3*r_1 - s_3*r_2 = 0
#
# t_1*t_2*(s_1*r_2 - s_2*r_1) + t_1*(-s_1*r_3 + s_3*r_1) + t_2*(-s_2*r_2 + s_2*r_2) + (s_2*r_3 - s_3*r_2) = 0
# t_1*t_2*(s_1*r_2 - s_2*r_1) + t_1*(s_3*r_1 - s_1*r_3) + 0 + (s_2*r_3 - s_3*r_2) = 0

# So we get:
# (s_1*r_2 - s_2*r_1)*t_1*t_2 + (s_3*r_1 - s_1*r_3)*t_1 + (s_2*r_3 - s_3*r_2) = 0 (mod n)

# Let's define:
# A = s_1*r_2 - s_2*r_1
# B = s_3*r_1 - s_1*r_3
# C = s_2*r_3 - s_3*r_2

# Then: A*t_1*t_2 + B*t_1 + C = 0 (mod n)

print("\nComputing constraint coefficients for signatures 0,1,2...")
r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

A = (s0*r1 - s1*r0) % n
B = (s2*r0 - s0*r2) % n
C = (s1*r2 - s2*r1) % n

print(f"A = {A}")
print(f"B = {B}")
print(f"C = {C}")

# We have: A*t_1*t_2 + B*t_1 + C = 0 (mod n)
# Solving for t_2:
# t_2 = -(B*t_1 + C) / (A*t_1) = -B/A - C/(A*t_1) (mod n)

# So t_2 is determined by t_1!

# Similarly, for signatures 1,2,3 we get another constraint on t_2, t_3.
# This gives us: t_3 as a function of t_2, which is a function of t_1.

# So all t_i values are determined by t_1!

# And t_1 = k_1/k_2 = h(str(cnt)) / h(str(cnt+c)).

# Now, for the correct t_1, all the derived t_i values should be consistent
# with the hash sequence.

# Specifically: t_i = h(str(cnt+(i-1)*c)) / h(str(cnt+i*c))
# And we derived: t_i = f_i(t_1) for some functions f_i.

# So: f_i(t_1) = h(str(cnt+(i-1)*c)) / h(str(cnt+i*c)) for all i.

# This is a system of equations in (t_1, cnt).

# Here's the key insight: for a RANDOM t_1, the derived t_i values won't
# satisfy the hash constraint (with overwhelming probability).
# But for the CORRECT t_1 (corresponding to the correct cnt), they will!

# So the attack is:
# 1. Express t_2, t_3, ..., t_m as functions of t_1.
# 2. Search for t_1 such that all t_i are consistent with the hash sequence.

# But searching over t_1 (256-bit) is infeasible.

# UNLESS we can set up a lattice to find t_1!

# The hash constraint is: t_i = h(str(cnt+(i-1)*c)) / h(str(cnt+i*c))
# This is hard to express algebraically.

# But the derived constraint is: f_i(t_1) must equal a specific ratio of hashes.
# For the correct t_1, this holds. For incorrect t_1, it doesn't.

# So if we compute f_2(t_1) for all possible t_1, and check against the
# constraint t_2 = h(str(cnt+c)) / h(str(cnt+2c)), we can eliminate invalid t_1.

# But this is still searching over 256-bit space.

# Hmm, let me think about this differently.

# The product t_1 * t_2 * ... * t_m = k_1 / k_{m+1}.
# This is h(str(cnt)) / h(str(cnt + m*c)).

# From the derived functions: t_1 * t_2 * ... * t_m = T(t_1) for some function T.
# And from the hash: t_1 * t_2 * ... * t_m = h(str(cnt)) / h(str(cnt + m*c)).

# These must be equal: T(t_1) = h(str(cnt)) / h(str(cnt + m*c)).

# The RHS is a function of cnt only.
# The LHS is a function of t_1 only.

# For the correct (t_1, cnt) pair, they're equal.

# But t_1 = h(str(cnt)) / h(str(cnt + c)), so actually t_1 is a function of cnt.
# So ultimately, everything is determined by cnt.

# The attack is: find cnt such that all constraints are satisfied.
# This is a search over 256-bit cnt.

# Actually wait. I recall that "modules" might hint at using
# the MODULE structure of the LATTICE.

# Let me set up a lattice where a short vector corresponds to the solution.

# From A*t_1*t_2 + B*t_1 + C = 0 (mod n):
# A*t_1*t_2 + B*t_1 + C = m*n for some integer m.

# This can be viewed as: the vector (A*t_1*t_2, B*t_1, C, -m*n) has sum 0.

# Hmm, the t_1*t_2 term makes this nonlinear.

# Let me try a different approach. Let's parameterize by k_1 instead of t_1.
# If we knew k_1, then:
# - From signature 0: x = (s_0*k_1 - z) / (k_1*r_0) (mod n)
# - k_2 = h(str(cnt + c)) where k_1 = h(str(cnt))
# - We can verify x against all other signatures.

# So the attack is: search for k_1 such that the derived x is consistent.
# But k_1 is 256-bit (hash output), so direct search is infeasible.

# UNLESS k_1 * G has a special x-coordinate (namely r_0)!
# We know (k_1 * G).x = r_0.

# So the search space for k_1 is: all 256-bit values k such that (k*G).x = r_0.
# This is still essentially all of Z_n (each x-coordinate corresponds to one k mod n).

# OK I'm stuck. Let me just try implementing a solution using
# Groebner bases or polynomial system solving.

print("\nSetting up polynomial system...")

# Variables: x, k_1, k_2, ..., k_m
# Equations:
# k_i * (s_i - x * r_i) - z = 0 (mod n) for all i
# These are m equations in m+1 variables (x and m k values).
# But we have additional constraints: k_{i+1} = h(str(cnt + i*c)) given k_i = h(str(cnt + (i-1)*c)).

# The hash constraints are nonlinear and can't be expressed polynomially.

# However, if we IGNORE the hash constraints and just solve the polynomial system,
# we get infinitely many solutions (one for each valid cnt).

# The UNIQUE solution is the one where the k values come from the hash sequence.

# Let me try setting up the polynomial ring and solving.

# Actually, for modular polynomial systems, we can use Groebner bases over Z_n.
# But Z_n is not a field (n is not prime in general... wait, n is prime for P-256).

# Actually, n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
# is the order of P-256, which is prime.

print(f"n is prime: {is_prime(n)}")

# Great, so we can work over F_n.

# Variables: x
# For each pair of signatures, we get a constraint.
# From signatures i, j: (k_i * s_i - k_j * s_j) = x * (k_i * r_i - k_j * r_j)
# Or: x = (k_i * s_i - k_j * s_j) / (k_i * r_i - k_j * r_j)

# These expressions should all equal the same x for correct k values.

# Let me try using just two signatures to express x as a function of k_1, k_2.
# Then use additional signatures to eliminate k_1 and k_2.

# From sigs 0, 1: x = (k_0 * s_0 - k_1 * s_1) / (k_0 * r_0 - k_1 * r_1)
# From sigs 1, 2: x = (k_1 * s_1 - k_2 * s_2) / (k_1 * r_1 - k_2 * r_2)

# Setting equal:
# (k_0 * s_0 - k_1 * s_1) / (k_0 * r_0 - k_1 * r_1) = (k_1 * s_1 - k_2 * s_2) / (k_1 * r_1 - k_2 * r_2)

# This is ONE equation in THREE unknowns (k_0, k_1, k_2).
# With more signatures, we get more equations but also more unknowns.

# The system is UNDERDETERMINED in general.

# The hash constraints provide the ADDITIONAL equations needed.
# But they're non-polynomial.

# Hmm, let me try a different approach.

# What if we treat this as a HIDDEN NUMBER PROBLEM?

# From the buggy formula: s = k^(-1)*z + x*r
# => s - x*r = k^(-1)*z
# => (s - x*r)^(-1) * z = k

# So k is determined by x.

# We want to find x such that for all signatures:
# (z * (s_i - x*r_i)^(-1) * G).x = r_i

# This is a constraint on x.

# Let me compute this for each signature and see if I can set up a system.

# For a fixed x, let k_i(x) = z * (s_i - x*r_i)^(-1) mod n.
# Then the constraint is: (k_i(x) * G).x = r_i.

# This defines a curve in x-space.

# The intersection of all these curves is the set of valid x values.
# For the correct ECDSA parameters, this intersection is a single point.

# How do we find this intersection?

# Actually, let me try a DIRECT NUMERICAL approach.
# For a given x, I can compute k_i(x) = z/(s_i - x*r_i) mod n.
# Then verify: is (k_i(x) * G).x == r_i?

# The function f_i(x) = (k_i(x) * G).x - r_i should be 0 for correct x.
# But f_i is highly nonlinear (involves EC scalar mult).

# Let me try Newton-Raphson or some other numerical method to find roots.

# Actually, in modular arithmetic, Newton-Raphson doesn't directly apply.

# Let me try a different tack: use the ECDSA VERIFICATION equation.

# For standard ECDSA, verification is:
# R = (s^(-1)*z)*G + (s^(-1)*r)*Q
# Check R.x == r.

# For our buggy ECDSA: s = k^(-1)*z + x*r
# => s*k = z + x*k*r
# => k = (s*k - z) / (x*r)  [doesn't help]

# Let me derive the verification equation for buggy ECDSA.
# s = k^(-1)*z + x*r
# s - x*r = k^(-1)*z
# k = z/(s - x*r)
# k*G = z/(s-x*r) * G

# We know Q = x*G. So x = dlog_G(Q).
# And r = (k*G).x.

# So: r = (z/(s-x*r) * G).x
#      = (z * (s-x*r)^(-1) * G).x

# Let u = s - x*r (mod n). Then r = (z/u * G).x = (z * u^(-1) * G).x.
# And u = s - x*r.

# We have: (z * u^(-1) * G).x = r.
# And: u = s - x*r.

# Combining: ((z * (s - x*r)^(-1)) * G).x = r.

# For VERIFICATION (if we knew x):
# Compute u = s - x*r (mod n)
# Compute R = u^(-1) * z * G
# Check R.x == r

# This is what our verify_x function does!

# For SOLVING (finding x):
# We have multiple (r, s, z) tuples that must all give the same x.

# From r = (z * (s - x*r)^(-1) * G).x:
# The point z * (s - x*r)^(-1) * G has x-coordinate r.
# So: z * (s - x*r)^(-1) * G = R where R.x = r.
# => z * G = (s - x*r) * R
# => z * G = s*R - x*r*R

# But R = k*G where k = z/(s-x*r), so r*R = r*k*G.
# And x*r*R = x*r*k*G = k*r*x*G = k*r*Q.

# So: z*G = s*R - k*r*Q
# => k*r*Q = s*R - z*G
# => k*Q = (s*R - z*G) / r  [dividing by scalar r in the mod]

# Since Q = x*G:
# k*x*G = (s*R - z*G) / r
# (k*x)*G = (s/r)*R - (z/r)*G

# Let s' = s/r (mod n), z' = z/r (mod n).
# (k*x)*G = s'*R - z'*G

# But k*x = k * dlog_G(Q) = k * dlog_G(Q).
# Hmm, this is getting circular.

# Let me try yet another approach: BIVARIATE Coppersmith.

# From k*(s - x*r) = z (mod n):
# k*s - k*x*r = z (mod n)
# k*s - z = k*x*r (mod n)
# (k*s - z) / r = k*x (mod n)

# If we define y = k*x, then:
# y = (k*s - z) / r (mod n)

# But y = k*x, and Q = x*G, and k*G = R.
# So y*G = k*x*G = k*Q.

# We have: y*G = k*Q where k = z/(s-x*r).
# And: y = (k*s - z) / r = k*s/r - z/r.

# Since k = z/(s - x*r):
# y = z*s / (r*(s - x*r)) - z/r = z * (s/(s-x*r) - 1) / r = z * (s - (s-x*r)) / (r*(s-x*r)) = z * x*r / (r*(s-x*r)) = z*x / (s - x*r)

# So y = z*x / (s - x*r) = z*x * k / z = k*x. Consistent!

# This doesn't give us new information.

# OK, let me try using the RESULTANT to eliminate variables.

# We have m signatures, giving m equations:
# k_i * (s_i - x*r_i) = z (mod n) for i = 1, ..., m

# These are m equations in m+1 unknowns (k_1, ..., k_m, x).

# If we take the RESULTANT of equations 1 and 2 with respect to k_1,
# we get an equation in (k_2, x).

# Actually, equation 1 is LINEAR in k_1: k_1 = z / (s_1 - x*r_1).
# So we can directly substitute.

# From eq 1: k_1 = z * (s_1 - x*r_1)^(-1)
# Substitute into eq 2's derived relationship:
# From eqs 1, 2: k_1*(s_1 - x*r_1) = k_2*(s_2 - x*r_2)
# => z = k_2*(s_2 - x*r_2)
# => k_2 = z / (s_2 - x*r_2)

# So all k_i = z / (s_i - x*r_i). This is just restating the original constraint.

# The ADDITIONAL constraint is that k_i = h(str(cnt + (i-1)*c)) for some cnt.

# For the CORRECT x, the k_i values satisfy this hash relationship.
# For INCORRECT x, they don't.

# How do we check this relationship without knowing cnt?

# The key is that consecutive k values have a SPECIFIC relationship:
# k_{i+1} = h(str(cnt + i*c)) where k_i = h(str(cnt + (i-1)*c)).

# If we could detect this "consecutive hash" relationship, we could verify x.

# But detecting this relationship requires knowing cnt, which we don't.

# UNLESS we can use the r values as proxies!
# r_i = (k_i * G).x
# r_{i+1} = (k_{i+1} * G).x

# For the correct k sequence, r_i are determined.
# For an incorrect k sequence, the r_i would be different.

# But we HAVE the r_i values from the signatures!
# So the verification is: do the computed k_i values give the observed r_i?

# This is exactly what verify_x does!

# So the problem is: how do we find x such that verify_x returns True?

# Direct search over x is infeasible (256 bits).

# Lattice reduction might help if we can set up the right lattice.

# Here's an idea: set up a lattice where a short vector corresponds to (x, k_1, ..., k_m).

# From k_i * (s_i - x*r_i) = z:
# k_i * s_i - k_i * x * r_i - z = 0 (mod n)

# This is BILINEAR in (k_i, x). We have m such equations.

# Let's try to linearize by introducing new variables.
# Let y_i = k_i * x. Then:
# k_i * s_i - y_i * r_i - z = 0 (mod n)

# Now we have 2m unknowns (k_1, ..., k_m, y_1, ..., y_m) and m equations.
# Plus the constraint: y_i = k_i * x for all i.

# From y_i = k_i * x and y_j = k_j * x:
# y_i / k_i = y_j / k_j
# y_i * k_j = y_j * k_i

# This is m*(m-1)/2 additional constraints.

# Total: m + m*(m-1)/2 = m*(m+1)/2 constraints, 2m unknowns.
# For m = 3: 6 constraints, 6 unknowns. Might be solvable!
# For m = 50: 1275 constraints, 100 unknowns. Overdetermined!

# But these are modular polynomial equations, which are tricky to solve.

# Let me try m = 3 first.

print("\nTrying polynomial system with 3 signatures...")

# Variables: k_0, k_1, k_2, x (or y_0, y_1, y_2 where y_i = k_i*x)
# Let's use y_i to eliminate x.

# From signature i: k_i * s_i - y_i * r_i = z (mod n)
# From y_i = k_i * x and y_j = k_j * x: y_i * k_j = y_j * k_i

# For i = 0, 1, 2:
# k_0 * s_0 - y_0 * r_0 = z
# k_1 * s_1 - y_1 * r_1 = z
# k_2 * s_2 - y_2 * r_2 = z

# Cross constraints:
# y_0 * k_1 = y_1 * k_0
# y_0 * k_2 = y_2 * k_0
# y_1 * k_2 = y_2 * k_1

# This is 6 polynomial equations in 6 unknowns (k_0, k_1, k_2, y_0, y_1, y_2).

# Let's set up the polynomial ring.
R.<k0, k1, k2, y0, y1, y2> = PolynomialRing(GF(n), 6)

r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

# Equations:
eq1 = k0 * s0 - y0 * r0 - z
eq2 = k1 * s1 - y1 * r1 - z
eq3 = k2 * s2 - y2 * r2 - z
eq4 = y0 * k1 - y1 * k0
eq5 = y0 * k2 - y2 * k0
eq6 = y1 * k2 - y2 * k1

I = R.ideal([eq1, eq2, eq3, eq4, eq5, eq6])

print("Computing Groebner basis...")
try:
    gb = I.groebner_basis()
    print(f"Groebner basis has {len(gb)} elements")
    for g in gb[:10]:
        print(f"  {g}")
except Exception as e:
    print(f"Error computing Groebner basis: {e}")

# This might take a while or might not give useful results...
# The system is underdetermined (6 equations, 6 unknowns, but polynomial degree > 1).

# Actually, let me check the variety dimension.
print(f"Dimension of ideal: {I.dimension()}")

# If dimension > 0, there are infinitely many solutions.
# We need additional constraints (the hash constraint) to pin down the solution.

# Since the hash constraint is non-algebraic, let me try a different approach.

# What if we use the SPECIFIC values of the hash function?
# For small cnt, we can compute k_i = h(str(cnt + (i-1)*c)) directly.

# Let me try: for cnt = 0, 1, 2, ..., compute the k sequence and check consistency.

print("\nBrute-forcing small cnt values (this won't find the answer but tests the setup)...")

found = False
for cnt in range(100):
    # Compute k values
    k_vals = [h(str(cnt + i*(c))) for i in range(3)]

    # Compute x from first signature
    k0_test = k_vals[0]
    # From s = k^(-1)*z + x*r:
    # x = (s - k^(-1)*z) / r = (s*k - z) / (k*r)
    x_test = ((s0 * k0_test - z) * pow(int(k0_test * r0), -1, n)) % n

    # Verify against signatures 1 and 2
    valid = True
    for i in range(1, 3):
        ri, si = signatures[i]
        ki_test = k_vals[i]
        expected_si = (pow(int(ki_test), -1, n) * z + x_test * ri) % n
        if expected_si != si:
            valid = False
            break

    if valid:
        print(f"Found cnt = {cnt}, x = {x_test}")
        found = True
        break

if not found:
    print("No valid cnt found in [0, 100)")

# Since brute force won't work for large cnt, let me try a more sophisticated approach.

# FINAL APPROACH: Use the lattice to find x directly by exploiting the
# redundancy in the signature equations.

# From m signatures, all with the same z:
# k_i = z / (s_i - x*r_i) for all i

# The key constraint is that (k_i * G).x = r_i.

# This means: r_i is the x-coordinate of (z / (s_i - x*r_i)) * G.

# This is a HIGHLY NONLINEAR constraint in x.

# But here's a linearization: for the CORRECT x, all these constraints hold.
# For an INCORRECT x, they fail.

# We can use ELIMINATION theory (resultants, Groebner bases) to find x.

# Actually, let me try computing the resultant of two constraints.

# Constraint from sig i: (z / (s_i - x*r_i)) * G has x-coord r_i.

# In polynomial form, this is: E(z / (s_i - x*r_i)) = r_i
# where E is the "x-coordinate of scalar mult" function.

# E is given by the elliptic curve addition formulas.

# For P-256: E(k) = (k*G).x

# The x-coordinate of k*G can be expressed as a RATIONAL FUNCTION of k!
# Specifically, using division polynomials:
# (k*G).x = (psi_k^2 - psi_{k-1}*psi_{k+1}) / (psi_k / x)^2 ... [very complex]

# This is doable but extremely messy.

# Let me try a SIMPLER approach: use multiple signatures to set up a
# LINEAR system in x.

# From the buggy formula: s_i = k_i^(-1)*z + x*r_i
# => s_i - x*r_i = k_i^(-1)*z
# => (s_i - x*r_i) = z / k_i

# If we know k_i, this is linear in x!

# So the attack is:
# 1. Guess k_1 (from the set of values such that (k_1*G).x = r_1).
# 2. Compute x = (s_1*k_1 - z) / (k_1*r_1) (mod n).
# 3. Verify x against other signatures.

# The set of k_1 values such that (k_1*G).x = r_1 is: all k such that k*G has x-coord r_1.
# This is at most 2n values (since each x-coord corresponds to 2 y-coords, and the group has order n).
# Actually, it's exactly 2 values: k and n-k (since (n-k)*G = -k*G has the same x-coord).

# Wait, that means there are only 2 candidates for k_1!

# Let me verify this.
# R_1 = k_1 * G has x-coord r_1.
# -R_1 = (n - k_1) * G also has x-coord r_1 (same x, different y).
# So k_1 or n - k_1 gives the point R_1 or -R_1.

# But we also know that k_1 = h(str(cnt)) for some cnt.
# And k_1 < 2^256 (hash output).

# So k_1 is either dlog(R_1) or dlog(-R_1) = n - dlog(R_1).
# But computing dlog is hard!

# Hmm, but we don't need to compute the dlog directly.
# We just need to check: is there a cnt such that h(str(cnt)) * G = R_1 (or -R_1)?

# This is still a preimage search (finding cnt given h(str(cnt)) * G = R_1).

# Unless there's some structure that makes this easier...

# Actually, here's the KEY INSIGHT I've been missing:

# The problem says we have 670 queries. We only used 50.
# Maybe the attack requires collecting MORE data?

# Or maybe we need to use the EXCHANGE functionality strategically?

# The exchange encrypts the flag with k*Q where k = h(str(cnt)).
# If we do an exchange, we get an encrypted blob.

# What if we do MULTIPLE exchanges and look for patterns?

# After signature i with message m: cnt += 1 + h(m) = 1 + z.
# After exchange: cnt += 1.

# So if we alternate sign and exchange, we can control cnt in different ways.

# Let me think about this...

# Scenario 1: sign, sign, ..., sign (50 times), exchange.
# Counter evolution: cnt_0 -> cnt_0 + 50*(1+z).
# Exchange uses k = h(str(cnt_0 + 50*(1+z))).

# Scenario 2: exchange, sign, ..., sign (50 times).
# Exchange uses k = h(str(cnt_0)).
# After exchange: cnt_0 + 1.
# After signs: cnt_0 + 1 + 50*(1+z).

# So the k values for exchanges in scenario 1 and 2 are different.

# Hmm, this doesn't immediately help.

# Let me try another approach: use the RELATIONSHIP between exchange k and sign k.

# If we sign first, then exchange:
# Sign 1: k_1 = h(str(cnt_0)), cnt becomes cnt_0 + (1+z).
# Exchange: k_ex = h(str(cnt_0 + (1+z))).

# So k_ex is the "next" hash after k_1.

# From the signature, we know r_1 = (k_1 * G).x and can compute "candidate" k_1 values.
# From the exchange, we know the ciphertext.

# If we could verify whether k_ex = h(str(cnt_0 + (1+z))) is correct, we could
# eliminate invalid cnt_0 values.

# But verification requires decrypting the ciphertext and checking if the result is valid.

# The flag format is "uoftctf{...}". So if decryption gives a valid flag, we win!

# ATTACK:
# 1. For each candidate (cnt_0, x):
#    a. Compute k_ex = h(str(cnt_0 + 50*(1+z))).
#    b. Compute AES key from (k_ex * Q).x.
#    c. Decrypt ciphertext.
#    d. Check if result is a valid flag.
# 2. The correct (cnt_0, x) will give the flag.

# But we still need to search over cnt_0 (256 bits), which is infeasible.

# UNLESS we can reduce the search space using the signatures!

# From the signatures, we have constraints on (cnt_0, x).
# If these constraints are "tight enough", they might uniquely determine (cnt_0, x).

# Let me think about the information content:
# - Each signature (r_i, s_i) gives us:
#   - r_i constrains k_i (k_i*G has x-coord r_i).
#   - s_i gives us s_i = k_i^(-1)*z + x*r_i.
# - Together, they constrain (k_i, x).

# For 50 signatures, we have 50 such constraints.
# The unknowns are: cnt_0 (which determines k_1, ..., k_50) and x.

# So we have 50 constraints and 2 unknowns (cnt_0, x).
# This is OVER-DETERMINED! In theory, the solution is unique.

# The challenge is FINDING this unique solution among 2^256 * 2^256 = 2^512 possibilities.

# With over-determination, maybe we can use LATTICE REDUCTION to find it.

# Here's a possible lattice setup:
# - Model k_i as functions of cnt_0: k_i = h(str(cnt_0 + (i-1)*(1+z))).
# - Model x as a function of cnt_0: x is the unique x satisfying all signature constraints for this cnt_0.
# - The valid (cnt_0, x) pairs lie on a 0-dimensional variety (finite set, hopefully just one point).

# The hash function makes k_i a non-algebraic function of cnt_0.
# This prevents direct application of algebraic techniques.

# But maybe we can use BRUTE FORCE with pruning:
# - Start with all 2^256 possible cnt_0 values.
# - For each cnt_0, compute k_1 = h(str(cnt_0)) and check if (k_1*G).x = r_1.
# - This prunes to about 2^256 / n ≈ 1 candidate.

# Wait, that's not quite right. Let me think again.

# For a random cnt_0, the probability that h(str(cnt_0)) * G has x-coord r_1 is about 2/n.
# (There are 2 values of k with (k*G).x = r_1: k and n-k. And k ranges over 2^256.)

# So about 2^256 * 2 / n ≈ 2^256 * 2 / 2^256 ≈ 2 values of cnt_0 satisfy the first constraint.

# For each of these, about 2 more satisfy the second constraint, etc.

# After 50 constraints, we'd have about 2^50 candidates... but actually each constraint
# is for a different k_i, and they're related through cnt_0!

# So the constraints are NOT independent. k_2 = h(str(cnt_0 + (1+z))), which is
# determined by cnt_0.

# Let me reconsider. For a random cnt_0:
# - k_1 = h(str(cnt_0)) is random-looking.
# - Probability that (k_1*G).x = r_1 is about 2/n.
# - IF this is satisfied, then k_2 = h(str(cnt_0 + (1+z))) is also determined.
# - Probability that (k_2*G).x = r_2 is about 2/n (independent of the first).
# - ...

# So the probability that a random cnt_0 satisfies ALL 50 constraints is about (2/n)^50 ≈ 0.

# This means there's essentially ONE cnt_0 that works, and we need to find it.

# The search space is 2^256. Even with pruning, this is too large for direct search.

# LATTICE APPROACH:
# Model the constraints as a lattice problem where the short vector corresponds to cnt_0.

# From (k_i*G).x = r_i:
# The x-coordinate function X(k) = (k*G).x is a rational function of k of degree ~n.
# This is too complex for lattice methods.

# Hmm, I'm stuck.

# Let me try a HEURISTIC: maybe cnt_0 has some special structure (small, specific pattern).

# Check if cnt_0 might be related to z, c, n, or other known values.

print("\nChecking for special structure in known values...")
print(f"z = {z}")
print(f"c = 1 + z = {c}")
print(f"n = {n}")
print(f"p = {p}")
print(f"z mod 1000 = {z % 1000}")
print(f"c mod 1000 = {c % 1000}")

# Let me try cnt_0 = 0 explicitly and see what happens.
print("\nTrying cnt_0 = 0...")
cnt_0 = 0
k1_test = h(str(cnt_0))
R1_test = int(k1_test) * G
print(f"k_1 = h('0') = {k1_test}")
print(f"R_1.x = {int(R1_test.xy()[0])}")
print(f"Expected r_1 = {r0}")
print(f"Match: {int(R1_test.xy()[0]) == r0}")

# Almost certainly doesn't match, as expected for random cnt_0.

# OK, I've spent a lot of time analyzing. Let me just try implementing
# the decryption assuming we somehow find x and cnt.

print("\n=== Setting up decryption ===")

ct = bytes.fromhex(ct_hex)
print(f"Ciphertext length: {len(ct)} bytes")

def try_decrypt(x, cnt, num_sigs, c, Q, ct):
    """Try to decrypt with given x and cnt."""
    # After num_sigs signatures, counter is cnt + num_sigs*(1+z)
    cnt_exchange = cnt + num_sigs * c
    k_exchange = h(str(cnt_exchange))

    # Compute shared secret: k*Q
    shared_point = int(k_exchange) * Q
    shared_x = int(shared_point.xy()[0])

    # Extract AES key and IV
    key = long_to_bytes(shared_x % (2**128), blocksize=16)
    iv = long_to_bytes(shared_x >> 128, blocksize=16)

    try:
        cipher = AES.new(key, AES.MODE_CBC, iv=iv)
        pt = unpad(cipher.decrypt(ct), 16)
        return pt
    except Exception as e:
        return None

# Let me at least verify the decryption logic is correct by trying a few values.
print("Testing decryption with dummy values (won't work but tests the setup)...")
dummy_pt = try_decrypt(0, 0, num_sigs, c, Q, ct)
print(f"Decryption with (x=0, cnt=0): {dummy_pt}")

# The real attack requires finding the correct (x, cnt) pair.
# Given time constraints, let me try a few more heuristics.

# Heuristic: maybe there's a pattern in the signature r values that helps.
print("\n=== Analyzing signature patterns ===")
r_vals = [r for r, s in signatures]
s_vals = [s for r, s in signatures]

# Check if any r values repeat
from collections import Counter
r_counter = Counter(r_vals)
for r, count in r_counter.items():
    if count > 1:
        print(f"r = {r} appears {count} times!")

# Check consecutive r differences
for i in range(min(5, len(r_vals)-1)):
    print(f"r_{i+1} - r_i = {(r_vals[i+1] - r_vals[i]) % n}")

print("\n=== Summary ===")
print("The attack requires finding cnt_0 such that all signature constraints are satisfied.")
print("This is computationally infeasible with brute force (256-bit search space).")
print("The 'modules' hint suggests a lattice approach, but the hash function")
print("makes direct lattice application challenging.")
print("")
print("Possible approaches:")
print("1. Use bivariate Coppersmith method (if applicable)")
print("2. Exploit special structure in the hash/counter relationship")
print("3. Use the exchange ciphertext as an additional constraint")
print("")
print("Data collected for further analysis:")
print(f"- {len(signatures)} signatures")
print(f"- Ciphertext: {ct_hex[:32]}...")
print(f"- Public key Q: ({Qx}, {Qy})")
