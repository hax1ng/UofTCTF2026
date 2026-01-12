#!/usr/bin/env sage
"""
Check if x = k_0 (private key equals first nonce).

From the buggy ECDSA: x = (s_0*k_0 - z)/(r_0*k_0)
If x = k_0:
  k_0 = (s_0*k_0 - z)/(r_0*k_0)
  r_0*k_0^2 = s_0*k_0 - z
  r_0*k_0^2 - s_0*k_0 + z = 0

This is a quadratic! We can solve for k_0.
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

print("=== Checking if x = k_0 ===")

r0, s0 = signatures[0]

# Quadratic: r_0*k_0^2 - s_0*k_0 + z = 0
# Solutions: k_0 = (s_0 ± sqrt(s_0^2 - 4*r_0*z)) / (2*r_0) mod n

# Work in the ring Z/nZ
Zn = Integers(n)

a_coef = Zn(r0)
b_coef = Zn(-s0)
c_coef = Zn(z)

discriminant = b_coef^2 - 4*a_coef*c_coef
print(f"Discriminant = {discriminant}")

# Check if discriminant is a quadratic residue mod n
if Zn(discriminant).is_square():
    print("Discriminant is a square mod n!")
    sqrt_disc = Zn(discriminant).sqrt()
    print(f"sqrt(discriminant) = {sqrt_disc}")

    k0_1 = (-b_coef + sqrt_disc) / (2*a_coef)
    k0_2 = (-b_coef - sqrt_disc) / (2*a_coef)

    print(f"\nSolution 1: k_0 = {k0_1}")
    print(f"Solution 2: k_0 = {k0_2}")

    # Verify each solution
    for sol_name, k0_candidate in [("Solution 1", k0_1), ("Solution 2", k0_2)]:
        print(f"\n=== Verifying {sol_name} ===")
        k0 = Integer(k0_candidate)

        # Check: x = k_0 means x*G = k_0*G
        x_candidate = k0
        x_G = int(x_candidate) * G
        print(f"x*G = {x_G}")
        print(f"Q = {Q}")
        print(f"x*G == Q? {x_G == Q}")

        if x_G == Q:
            print(f"\n*** FOUND x = {x_candidate} ***")

            # Now find the counter
            # k_0 = h(str(cnt_0))
            # We need to find cnt_0 such that h(str(cnt_0)) = k_0
            # This is finding a preimage, which is hard for SHA256
            # But maybe k_0 corresponds to a small counter?

            print("\nSearching for cnt_0 such that h(str(cnt_0)) = k_0...")
            for cnt_test in range(10000000):
                if cnt_test % 1000000 == 0:
                    print(f"  Checked {cnt_test}...")
                if h(str(cnt_test)) == int(k0):
                    print(f"*** FOUND cnt_0 = {cnt_test} ***")
                    break
            else:
                print("cnt_0 not found in small range")
                print("But we already have x = k_0, which is enough!")

else:
    print("Discriminant is NOT a square mod n.")
    print("x ≠ k_0 (at least not for signature 0)")

# Also check x = k_i for other i
print("\n=== Checking x = k_i for other signatures ===")
for i in range(1, 5):
    ri, si = signatures[i]

    # Quadratic: r_i*k^2 - s_i*k + z = 0
    a_coef = Zn(ri)
    b_coef = Zn(-si)
    c_coef = Zn(z)

    disc = b_coef^2 - 4*a_coef*c_coef

    if Zn(disc).is_square():
        sqrt_d = Zn(disc).sqrt()
        k_1 = (-b_coef + sqrt_d) / (2*a_coef)
        k_2 = (-b_coef - sqrt_d) / (2*a_coef)

        for k_cand in [k_1, k_2]:
            k = Integer(k_cand)
            if int(k)*G == Q:
                print(f"*** FOUND x = k_{i} = {k} ***")
    else:
        print(f"Signature {i}: discriminant not a square")
