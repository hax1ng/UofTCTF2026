#!/usr/bin/env sage
"""
Use the equation s*R - z*G = r*Q to find correct R sign choices.

For buggy ECDSA: s = k^(-1)*z + x*r
=> s*k = z + x*r*k
=> s*k*G - z*G = x*r*k*G
=> s*R - z*G = x*r*R = r*(x*G) = r*Q

So for CORRECT R: s*R - z*G = r*Q
"""

from hashlib import sha256

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

def long_to_bytes(n, length=None):
    if length is None:
        length = (n.bit_length() + 7) // 8 if n > 0 else 1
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

print("=== Verifying R signs using s*R - z*G = r*Q ===")

# Compute z*G
zG = int(z) * G
print(f"z*G = {zG}")
print(f"Q = {Q}")

# For each signature, find R and check which sign gives s*R - z*G = r*Q
correct_signs = []

for i in range(min(10, len(signatures))):
    r_i, s_i = signatures[i]

    # Find R_i (both signs)
    y_sq = K(r_i)^3 + a_curve*K(r_i) + b_curve
    if not y_sq.is_square():
        print(f"Signature {i}: No point with x-coordinate r_i")
        continue

    y = y_sq.sqrt()
    R_pos = E(r_i, y)
    R_neg = E(r_i, -y)

    # Compute r*Q (expected RHS)
    rQ = int(r_i) * Q

    # Check which sign works
    for sign, R in [(0, R_pos), (1, R_neg)]:
        LHS = int(s_i) * R - zG
        if LHS == rQ:
            print(f"Signature {i}: Sign {sign} works! R = {R}")
            correct_signs.append((i, sign, R))
            break
    else:
        print(f"Signature {i}: Neither sign works!")

print(f"\n=== Found {len(correct_signs)} correct sign choices ===")

# Now we have the correct R values
# R = k*G, so k = ECDLP(R, G)
# We still can't compute k directly...

# But maybe there's a pattern in the R values?
print("\n=== Analyzing R points ===")
if len(correct_signs) >= 2:
    _, _, R0 = correct_signs[0]
    _, _, R1 = correct_signs[1]

    print(f"R_0 = {R0}")
    print(f"R_1 = {R1}")

    # R_1 - R_0 = (k_1 - k_0)*G = delta_k * G
    diff = R1 - R0
    print(f"R_1 - R_0 = {diff}")

    # If k_1 - k_0 is small or special, we might find it
    # k_0 = h(str(cnt))
    # k_1 = h(str(cnt + c))
    # k_1 - k_0 is NOT algebraically related to c

    # Check if diff is a small multiple of G
    print("\nChecking if R_1 - R_0 = small * G...")
    for small in range(-10000, 10001):
        if small == 0:
            continue
        if small * G == diff:
            print(f"*** R_1 - R_0 = {small} * G ***")
            print(f"So k_1 - k_0 = {small} mod n")
            break
    else:
        print("R_1 - R_0 is not a small multiple of G")

# Alternative: use the Q verification to derive x
print("\n=== Deriving x from signatures ===")
# We know: s*R - z*G = r*Q
# So: Q = (s*R - z*G) / r = (s*R - z*G) * r^(-1)

if len(correct_signs) >= 1:
    _, _, R0 = correct_signs[0]
    r0, s0 = signatures[0]

    Q_derived = int(pow(int(r0), -1, n)) * (int(s0)*R0 - zG)
    print(f"Q derived from sig 0: {Q_derived}")
    print(f"Q actual: {Q}")
    print(f"Match: {Q_derived == Q}")

# Since Q is known, we can verify but not find x
# x = ECDLP(Q, G) is the hard problem

print("\n=== Summary ===")
print("We verified the correct R signs using s*R - z*G = r*Q")
print("The R points are k*G where k = h(str(cnt + i*c))")
print("Finding k requires either brute-forcing cnt or solving ECDLP")
print("The 'modules' hint remains unexplained...")
