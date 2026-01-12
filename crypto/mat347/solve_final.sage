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

print("=== MAT347 CTF Challenge - Final Analysis ===")
print(f"Loaded {len(signatures)} signatures")
print(f"z = h('a') = {z}")
print(f"c = 1 + h('a') = {c}")
print(f"Note: c = z + 1")

# Key insight: the Mobius transformation chain has special structure
# Let's compute it and look for patterns

# Build the composed Mobius matrix
M = matrix(Integers(n), [[1, 0], [0, 1]])

for i in range(len(signatures) - 2):
    ri, si = signatures[i]
    ri1, si1 = signatures[i+1]
    ri2, si2 = signatures[i+2]

    Ai = (si*ri1 - si1*ri) % n
    Bi = (si*ri2 - si2*ri) % n
    Ci = (si2*ri1 - si1*ri2) % n

    Mi = matrix(Integers(n), [[Bi, Ci], [Ai, 0]])
    M = Mi * M

print(f"\nComposed Mobius matrix M (48 transformations):")
print(f"M = [[{M[0,0]}, {M[0,1]}],")
print(f"     [{M[1,0]}, {M[1,1]}]]")

det_M = M.determinant()
print(f"\ndet(M) = {det_M}")

# Check if det(M) has any special structure
print(f"\ndet(M) factorization attempt...")
try:
    det_factors = factor(Integer(det_M))
    print(f"det(M) factors: {det_factors}")
except:
    print("det(M) is likely prime or hard to factor")

# The equation is: t_{m-2} = (M[0,0]*t_0 + M[0,1]) / (M[1,0]*t_0 + M[1,1])
# And we know: t_0 * t_1 * ... * t_{m-2} = k_0/k_{m-1}

# Let's try to use the EC point constraints more directly
print("\n=== EC Point Analysis ===")

# Compute P1 and P2 for the ECDLP constraint
r0, s0 = signatures[0]
r1, s1 = signatures[1]

P1 = int(s0) * G - int(r0) * Q
P2 = int(s1) * G - int(r1) * Q

print(f"P1 = s_0*G - r_0*Q = {P1}")
print(f"P2 = s_1*G - r_1*Q = {P2}")
print(f"Order of P1: {P1.order()}")

# The constraint is t_0 * P1 = P2
# If we could find t_0, we'd have: x = (t_0*s_0 - s_1)/(t_0*r_0 - r_1)

# Let's try using the chain structure
# B_i = k_i * Q (computable from signatures)

print("\n=== Computing B_i = k_i * Q points ===")

B_points = []
for i, (ri, si) in enumerate(signatures[:10]):
    y_sq = K(ri)^3 + a*K(ri) + b
    if y_sq.is_square():
        yi = y_sq.sqrt()
        Ri_pos = E(ri, yi)
        Ri_neg = E(ri, -yi)

        # B_i = (s_i * R_i - z * G) / r_i
        Bi_pos = (int(si) * Ri_pos - int(z) * G)
        Bi_pos = pow(int(ri), -1, n) * Bi_pos

        Bi_neg = (int(si) * Ri_neg - int(z) * G)
        Bi_neg = pow(int(ri), -1, n) * Bi_neg

        B_points.append((Bi_pos, Bi_neg))
        print(f"B_{i} (pos y): {Bi_pos}")

# Check relationship between consecutive B points
print("\n=== Checking B_i chain structure ===")
# B_i = t_i * B_{i+1} where t_i = k_i/k_{i+1}

# For a MITM attack, we could try:
# - Precompute k*Q for many k values
# - Store in hash table
# - Check if any B_i matches

print("\n=== Summary of attack vectors ===")
print("1. ECDLP: Find t_0 such that t_0*P1 = P2")
print("   - P1 and P2 are known EC points")
print("   - t_0 = k_0/k_1 is about 256 bits")
print("   - Standard ECDLP on P-256 is infeasible")

print("\n2. Counter search: Find cnt_0 such that all constraints match")
print("   - cnt_0 is 256 bits (random)")
print("   - Brute force is infeasible")
print("   - Maybe MITM if counter has structure?")

print("\n3. Lattice: Use 'modules' hint for lattice attack")
print("   - Need to find a suitable lattice formulation")
print("   - The Mobius structure might help?")

# One more thing: check if the determinant or trace has special properties
trace_M = M.trace()
print(f"\n=== Matrix properties ===")
print(f"trace(M) = {trace_M}")
print(f"det(M) = {det_M}")
print(f"characteristic poly coefficients might reveal structure")

char_poly = M.charpoly()
print(f"char_poly(M) = {char_poly}")

# The eigenvalues of M might have special structure
print("\n=== Looking for eigenvalue structure ===")
try:
    eigs = M.eigenvalues()
    print(f"Eigenvalues: {eigs}")
except:
    print("Could not compute eigenvalues over Z_n")

# Try computing eigenvalues in extension field
print("\nTrying to factor characteristic polynomial...")
R_x = PolynomialRing(GF(n), 'x')
char_poly_mod = R_x(list(char_poly))
print(f"char_poly mod n = {char_poly_mod}")
try:
    roots = char_poly_mod.roots()
    print(f"Roots: {roots}")
except:
    print("No roots found in base field")
