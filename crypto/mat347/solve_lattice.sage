#!/usr/bin/env sage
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
a = K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
b = K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
E = EllipticCurve(K, (a, b))
G = E(Gx, Gy)
Q = E(Qx, Qy)
E.set_order(n * 0x1)

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

print(f"Loaded {len(signatures)} signatures")

# Key insight from the buggy ECDSA:
# s = k^(-1)*z + x*r (buggy)
# k*(s - x*r) = z
# k = z/(s - x*r)

# For verification: (k*G).x should equal r

# The equation t_0 * P1 = P2 determines t_0 = k_0/k_1 uniquely.
# But computing t_0 requires ECDLP.

# Alternative approach: Use the algebraic constraints directly.

# From consecutive signatures (0,1):
# k_0 * (s_0 - x*r_0) = z
# k_1 * (s_1 - x*r_1) = z

# So: k_0 * (s_0 - x*r_0) = k_1 * (s_1 - x*r_1)
# Let t = k_0/k_1 (unknown):
# t * (s_0 - x*r_0) = s_1 - x*r_1
# t*s_0 - t*x*r_0 = s_1 - x*r_1
# t*s_0 - s_1 = x*(t*r_0 - r_1)
# x = (t*s_0 - s_1) / (t*r_0 - r_1)

# Similarly from (1,2):
# x = (t'*s_1 - s_2) / (t'*r_1 - r_2) where t' = k_1/k_2

# For these to be equal (same x):
# (t*s_0 - s_1) / (t*r_0 - r_1) = (t'*s_1 - s_2) / (t'*r_1 - r_2)

# Cross multiplying:
# (t*s_0 - s_1) * (t'*r_1 - r_2) = (t'*s_1 - s_2) * (t*r_0 - r_1)

# This relates t and t'.

# From the hash constraint: t = k_0/k_1 and t' = k_1/k_2.
# So t * t' = k_0/k_2.

# We have:
# 1. (t*s_0 - s_1) * (t'*r_1 - r_2) = (t'*s_1 - s_2) * (t*r_0 - r_1)
# 2. t * t' = k_0/k_2 (another constraint from hash sequence)

# Expanding equation 1:
# t*t'*s_0*r_1 - t*s_0*r_2 - t'*s_1*r_1 + s_1*r_2 = t*t'*s_1*r_0 - t'*s_1*r_1 - t*s_2*r_0 + s_2*r_1

# Simplifying (t'*s_1*r_1 cancels):
# t*t'*s_0*r_1 - t*s_0*r_2 + s_1*r_2 = t*t'*s_1*r_0 - t*s_2*r_0 + s_2*r_1
# t*t'*(s_0*r_1 - s_1*r_0) = t*s_0*r_2 - t*s_2*r_0 + s_2*r_1 - s_1*r_2
# t*t'*(s_0*r_1 - s_1*r_0) = t*(s_0*r_2 - s_2*r_0) + (s_2*r_1 - s_1*r_2)

# Let's denote:
# A = s_0*r_1 - s_1*r_0
# B = s_0*r_2 - s_2*r_0
# C = s_2*r_1 - s_1*r_2 = -(s_1*r_2 - s_2*r_1)

r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

A = (s0*r1 - s1*r0) % n
B = (s0*r2 - s2*r0) % n
C = (s2*r1 - s1*r2) % n

print(f"\nA = s0*r1 - s1*r0 = {A}")
print(f"B = s0*r2 - s2*r0 = {B}")
print(f"C = s2*r1 - s1*r2 = {C}")

# Equation: A*t*t' + B*t + C = 0 (mod n)

# Actually wait, let me redo this more carefully.
# From the cross-multiply:
# (t*s_0 - s_1) * (t'*r_1 - r_2) = (t'*s_1 - s_2) * (t*r_0 - r_1)

# LHS = t*t'*s_0*r_1 - t*s_0*r_2 - t'*s_1*r_1 + s_1*r_2
# RHS = t*t'*s_1*r_0 - t'*s_1*r_1 - t*s_2*r_0 + s_2*r_1

# LHS - RHS = 0:
# t*t'*s_0*r_1 - t*s_0*r_2 - t'*s_1*r_1 + s_1*r_2 - t*t'*s_1*r_0 + t'*s_1*r_1 + t*s_2*r_0 - s_2*r_1 = 0

# t*t' terms: s_0*r_1 - s_1*r_0 = A
# t' terms: -s_1*r_1 + s_1*r_1 = 0
# t terms: -s_0*r_2 + s_2*r_0 = -(s_0*r_2 - s_2*r_0) = -B
# constant: s_1*r_2 - s_2*r_1 = -C

# So: A*t*t' - B*t - C = 0 (mod n)
# Or: A*t*t' = B*t + C (mod n)

# From this: t' = (B*t + C) / (A*t) = B/A + C/(A*t)

print(f"\nEquation: A*t*t' = B*t + C (mod n)")
print(f"=> t' = B/A + C/(A*t)")

# Let's define u = k_0*k_1*k_2 (product of three consecutive nonces).
# And v = k_0/k_2 = t*t'.

# From the equation: A*v = B*t + C
# So: v = (B*t + C)/A

# And: v = t*t', so t' = v/t = (B*t + C)/(A*t)

# For the CORRECT t (coming from hash sequence), v is also determined by hash sequence.
# Let's check: v = k_0/k_2 = h(str(cnt))/h(str(cnt+2c))

# Now here's a key insight:
# From signatures (0,2), we can get another constraint on x:
# x = (v*s_0 - s_2) / (v*r_0 - r_2) where v = k_0/k_2

# Setting this equal to x from (0,1):
# (t*s_0 - s_1) / (t*r_0 - r_1) = (v*s_0 - s_2) / (v*r_0 - r_2)

# Cross multiply:
# (t*s_0 - s_1) * (v*r_0 - r_2) = (v*s_0 - s_2) * (t*r_0 - r_1)

# Expanding... (this gets messy)

# Actually, let me try a direct numerical approach.
# The equation t' = B/A + C/(A*t) gives t' as a function of t.
# For the hash constraint: t = h(str(cnt))/h(str(cnt+c)) and t' = h(str(cnt+c))/h(str(cnt+2c)).

# So: t' * t = h(str(cnt)) / h(str(cnt+2c)) = v (say)

# And from our equation: v = (B*t + C)/A.

# So: t * ((B*t + C)/A) / t = (B*t + C)/A  ... wait that's circular.

# Let me approach this differently.
# We have: t' = (B*t + C)/(A*t)
# And: t' = k_1/k_2 = h(str(cnt+c))/h(str(cnt+2c))

# For a candidate cnt:
# t_candidate = h(str(cnt))/h(str(cnt+c))
# t'_candidate = h(str(cnt+c))/h(str(cnt+2c))
# Check: t'_candidate == (B*t_candidate + C)/(A*t_candidate)?

# This is the VERIFICATION check! Let me implement it.

def verify_cnt(cnt):
    """Check if cnt is consistent with the signature constraints."""
    k0 = h(str(cnt))
    k1 = h(str(cnt + c))
    k2 = h(str(cnt + 2*c))

    t = (k0 * pow(k1, -1, n)) % n
    t_prime = (k1 * pow(k2, -1, n)) % n

    # Check: t' == (B*t + C)/(A*t) mod n
    lhs = t_prime
    rhs = ((B*t + C) * pow(A*t, -1, n)) % n

    return lhs == rhs

print("\nChecking small cnt values...")
for cnt_test in range(100):
    if verify_cnt(cnt_test):
        print(f"cnt = {cnt_test} passes the first constraint!")

        # Verify against more signatures
        all_pass = True
        for i in range(len(signatures) - 2):
            ri, si = signatures[i]
            ri1, si1 = signatures[i+1]
            ri2, si2 = signatures[i+2]

            Ai = (si*ri1 - si1*ri) % n
            Bi = (si*ri2 - si2*ri) % n
            Ci = (si2*ri1 - si1*ri2) % n

            ki = h(str(cnt_test + i*c))
            ki1 = h(str(cnt_test + (i+1)*c))
            ki2 = h(str(cnt_test + (i+2)*c))

            ti = (ki * pow(ki1, -1, n)) % n
            ti_prime = (ki1 * pow(ki2, -1, n)) % n

            lhs = ti_prime
            if (Ai * ti) % n == 0:
                all_pass = False
                break
            rhs = ((Bi*ti + Ci) * pow(Ai*ti, -1, n)) % n

            if lhs != rhs:
                all_pass = False
                break

        if all_pass:
            print(f"cnt = {cnt_test} passes ALL constraints!")
            # Compute x
            k0 = h(str(cnt_test))
            x = ((s0 * k0 - z) * pow(k0 * r0, -1, n)) % n
            print(f"x = {x}")
            if x * G == Q:
                print("VERIFIED: x*G == Q!")

                # Decrypt the flag!
                k_exchange = h(str(cnt_test + num_sigs * c))
                shared_point = int(k_exchange) * Q
                shared_x = Integer(shared_point.xy()[0])
                key = long_to_bytes(int(shared_x % (2**128)), 16)
                iv = long_to_bytes(int(shared_x >> 128), 16)
                print(f"AES Key: {key.hex()}")
                print(f"AES IV: {iv.hex()}")
            break
else:
    print("No valid cnt found in [0, 100)")

# Since small cnt won't work, let's think about this differently.
# The constraint is: t' = (B*t + C)/(A*t)
# This is a Mobius transformation!

# Let's analyze the structure.
# t' = f(t) = (B*t + C)/(A*t) = B/A + C/(A*t)

# For the hash sequence: t' = h(str(cnt+c))/h(str(cnt+2c))
# And: t = h(str(cnt))/h(str(cnt+c))

# Note: h(str(cnt+c)) appears in both t and t'!
# Let's denote: a = h(str(cnt)), b = h(str(cnt+c)), c' = h(str(cnt+2c)).
# Then: t = a/b, t' = b/c'.

# From the constraint: b/c' = B*(a/b)/A + C/(A*(a/b)) = B*a/(A*b) + C*b/(A*a)
# Multiply by A*a*b*c':
# A*a*b^2 = B*a^2*c' + C*b^2*c'

# Hmm, this involves a, b, c' = hash outputs. Hard to exploit directly.

print("\n=== Trying alternative approach ===")

# The key constraint is: the t values must satisfy the Mobius transformation.
# t_1 = f_0(t_0)
# t_2 = f_1(t_1)
# ...
# where f_i is derived from signatures (i, i+1, i+2).

# The composition f_{m-3} ∘ ... ∘ f_1 ∘ f_0 maps t_0 to t_{m-2}.

# For the hash sequence:
# t_0 = k_0/k_1
# t_{m-2} = k_{m-2}/k_{m-1}
# And: t_0 * t_1 * ... * t_{m-2} = k_0/k_{m-1}

# Let's compute the composed Mobius transformation and see its structure.

# f(t) = (B*t + C)/(A*t) = B/A + C/(A*t) is a LINEAR FRACTIONAL transformation.
# The composition of linear fractional transformations is also linear fractional.

# Let's represent f(t) = (alpha*t + beta)/(gamma*t + delta) with matrix [[alpha, beta], [gamma, delta]].
# Our f(t) = (B*t + C)/(A*t) corresponds to [[B, C], [A, 0]].

# Composition of transformations corresponds to matrix multiplication!

print("Computing composed Mobius transformation...")

# Start with identity matrix
M = matrix(Integers(n), [[1, 0], [0, 1]])

for i in range(len(signatures) - 2):
    ri, si = signatures[i]
    ri1, si1 = signatures[i+1]
    ri2, si2 = signatures[i+2]

    Ai = (si*ri1 - si1*ri) % n
    Bi = (si*ri2 - si2*ri) % n
    Ci = (si2*ri1 - si1*ri2) % n

    # f_i(t) = (Bi*t + Ci)/(Ai*t) ~ [[Bi, Ci], [Ai, 0]]
    Mi = matrix(Integers(n), [[Bi, Ci], [Ai, 0]])

    M = Mi * M  # Compose transformations

print(f"Composed matrix M:\n{M}")
print(f"M[0,0] = {M[0,0]}")
print(f"M[0,1] = {M[0,1]}")
print(f"M[1,0] = {M[1,0]}")
print(f"M[1,1] = {M[1,1]}")

# The composed transformation is:
# t_{m-2} = (M[0,0]*t_0 + M[0,1]) / (M[1,0]*t_0 + M[1,1])

# For the hash constraint:
# t_0 = k_0/k_1
# t_{m-2} = k_{m-2}/k_{m-1}

# And we know: t_0 * t_1 * ... * t_{m-2} = k_0/k_{m-1}

# The product can also be expressed in terms of the Mobius parameters.
# Actually, for f(t) = (at+b)/(ct+d), the product t*f(t) = t*(at+b)/(ct+d) = (at^2+bt)/(ct+d).
# This is not a simple Mobius transformation.

# Let me try a different approach: use the determinant.
# det(M) = M[0,0]*M[1,1] - M[0,1]*M[1,0]

det_M = M.determinant()
print(f"\ndet(M) = {det_M}")

# For Mobius transformations, the determinant scales in a predictable way.
# det([[a,b],[c,d]]) * det([[a',b'],[c',d']]) = det([[aa'+bc', ...],[...]])

# Hmm, let me think about this more...

# Actually, here's a key insight:
# The PRODUCT t_0 * t_1 * ... * t_{m-2} = k_0/k_{m-1}.
#
# We can compute this product from the composed transformation!
# If we substitute t_0 into the composed transformation, we get t_{m-2}.
# But we also know: t_0 * t_1 * ... * t_{m-2} = ???

# Let's compute the product formula.
# t_1 = f_0(t_0) = (B_0*t_0 + C_0)/(A_0*t_0)
# t_0 * t_1 = t_0 * (B_0*t_0 + C_0)/(A_0*t_0) = (B_0*t_0 + C_0)/A_0

# Hmm, the product t_0 * t_1 = (B_0*t_0 + C_0)/A_0 is LINEAR in t_0!

print("\n=== Computing product formula ===")

# t_0 * t_1 = (B_0*t_0 + C_0)/A_0
# Let's verify: t_1 = (B_0*t_0 + C_0)/(A_0*t_0), so t_0*t_1 = (B_0*t_0 + C_0)/A_0. Yes!

# t_0 * t_1 * t_2 = ((B_0*t_0 + C_0)/A_0) * t_2
#                = ((B_0*t_0 + C_0)/A_0) * (B_1*t_1 + C_1)/(A_1*t_1)
#                = (B_0*t_0 + C_0) * (B_1*t_1 + C_1) / (A_0 * A_1 * t_1)

# This is getting complicated. Let me just compute it numerically.

# Define P_i = t_0 * t_1 * ... * t_i (partial products)
# P_0 = t_0
# P_1 = t_0 * t_1 = (B_0*t_0 + C_0)/A_0
# P_2 = P_1 * t_2 = ((B_0*t_0 + C_0)/A_0) * ((B_1*t_1 + C_1)/(A_1*t_1))

# Since t_1 = (B_0*t_0 + C_0)/(A_0*t_0), we have:
# P_2 = (B_0*t_0 + C_0)/A_0 * (B_1*(B_0*t_0 + C_0)/(A_0*t_0) + C_1) / (A_1*(B_0*t_0 + C_0)/(A_0*t_0))
# This is a rational function in t_0.

# Let me just track the numerator and denominator as polynomials in t_0.

# P = num / den where num and den are polynomials in t_0.
# Initially: P = t_0/1, so num = t_0, den = 1.

# After multiplying by t_1 = (B_0*t_0 + C_0)/(A_0*t_0):
# P = (t_0 * (B_0*t_0 + C_0)) / (A_0*t_0) = (B_0*t_0 + C_0) / A_0
# num = B_0*t_0 + C_0, den = A_0

R_t = PolynomialRing(Integers(n), 't0')
t0_var = R_t.gen()

num = t0_var  # Initial: P_0 = t_0
den = R_t(1)  # Initial denominator

for i in range(len(signatures) - 2):
    ri, si = signatures[i]
    ri1, si1 = signatures[i+1]
    ri2, si2 = signatures[i+2]

    Ai = (si*ri1 - si1*ri) % n
    Bi = (si*ri2 - si2*ri) % n
    Ci = (si2*ri1 - si1*ri2) % n

    # t_{i+1} = (Bi*t_i + Ci)/(Ai*t_i)
    # P_{i+1} = P_i * t_{i+1}

    # Express t_i in terms of t_0 using the composed transformation.
    # Actually, let's compute step by step.

    # For simplicity, just compute the first few products analytically.
    if i == 0:
        # P_1 = t_0 * t_1 = (B_0*t_0 + C_0)/A_0
        num = Bi * t0_var + Ci
        den = R_t(Ai)
    # For subsequent i, the computation gets complicated...

# Let's just print what we have for P_1
print(f"\nP_1 = t_0 * t_1 = ({num}) / ({den})")

# For the hash constraint: P_{m-2} = k_0/k_{m-1}
# So: (num evaluated at t_0) / (den evaluated at t_0) = k_0/k_{m-1}

# Cross-multiplying: num(t_0) * k_{m-1} = den(t_0) * k_0
# This is a polynomial equation in t_0!

# But t_0 = k_0/k_1, so:
# num(k_0/k_1) * k_{m-1} = den(k_0/k_1) * k_0

# This is still a constraint on (k_0, k_1, k_{m-1}), which are hash outputs.

print("\n=== Final summary ===")
print("The constraint equations form a Mobius transformation chain.")
print("The composed transformation maps t_0 to t_{m-2}.")
print("The product t_0 * t_1 * ... * t_{m-2} = k_0/k_{m-1} is a rational function of t_0.")
print("")
print("Finding the correct t_0 (and hence cnt) requires:")
print("1. Either solving ECDLP (t_0 * P1 = P2)")
print("2. Or searching over cnt (256-bit space)")
print("")
print("Without additional structure, both approaches are computationally infeasible.")
