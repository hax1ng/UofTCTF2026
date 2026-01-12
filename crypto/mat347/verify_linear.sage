#!/usr/bin/env sage
"""
Verify the linear structure and its implications.

Key insight: The constraint A*t_i*t_{i+1} + B*t_i + D = 0 can be rewritten as:
A*u_{i+2} + B*u_{i+1} + D*u_i = 0

where u_i = t_0 * t_1 * ... * t_{i-1} = k_0/k_i

This is a LINEAR recurrence!

The EC constraint P_i = u_i * P_0 should hold for all i.

Combining: A*P_{i+2} + B*P_{i+1} + D*P_i = O (point at infinity)

Let's verify this identity.
"""

from hashlib import sha256

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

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

# Compute P_i = s_i*G - r_i*Q
P_points = []
for r_i, s_i in signatures:
    P_i = int(s_i) * G - int(r_i) * Q
    P_points.append(P_i)

# Compute constraint coefficients
constraints = []
for i in range(len(signatures) - 2):
    r_i, s_i = signatures[i]
    r_i1, s_i1 = signatures[i+1]
    r_i2, s_i2 = signatures[i+2]

    A = (s_i*r_i1 - s_i1*r_i) % n
    B = (s_i2*r_i - s_i*r_i2) % n
    D = (s_i1*r_i2 - s_i2*r_i1) % n

    constraints.append((A, B, D))

print("=== Verifying linear identity ===")
print("Checking if A*P_{i+2} + B*P_{i+1} + D*P_i = O for each constraint...")

all_ok = True
for i, (A, B, D) in enumerate(constraints):
    # Compute A*P_{i+2} + B*P_{i+1} + D*P_i
    result = int(A) * P_points[i+2] + int(B) * P_points[i+1] + int(D) * P_points[i]

    if result == E(0):
        if i < 5 or i == len(constraints) - 1:
            print(f"  Constraint {i}: OK (point at infinity)")
    else:
        print(f"  Constraint {i}: FAIL! Result = {result}")
        all_ok = False

if all_ok:
    print(f"\nAll {len(constraints)} constraints satisfied!")

    # Now let's use this to derive x!
    # The key insight is that P_i = u_i * P_0 where u_i = k_0/k_i

    # Since the linear recurrence is satisfied, we can express u_{m-1} in terms of u_1 = t_0
    # u_{m-1} = (matrix product) * [t_0, 1]^T

    print("\n=== Computing transfer matrix ===")

    # The recurrence: u_{i+2} = (-B_i*u_{i+1} - D_i*u_i) / A_i
    # In matrix form: [u_{i+2}, u_{i+1}]^T = M_i * [u_{i+1}, u_i]^T
    # where M_i = [[-B_i/A_i, -D_i/A_i], [1, 0]]

    # Product M = M_{m-3} * M_{m-4} * ... * M_0

    M = matrix(Zn, [[1, 0], [0, 1]])  # Identity

    for i, (A, B, D) in enumerate(constraints):
        A_inv = Zn(A)^(-1)
        M_i = matrix(Zn, [[-B*A_inv, -D*A_inv], [1, 0]])
        M = M_i * M

    print(f"Transfer matrix M:")
    print(f"  M[0,0] = {M[0,0]}")
    print(f"  M[0,1] = {M[0,1]}")
    print(f"  M[1,0] = {M[1,0]}")
    print(f"  M[1,1] = {M[1,1]}")

    # The relationships:
    # [u_{m-1}, u_{m-2}]^T = M * [u_1, u_0]^T = M * [t_0, 1]^T
    # So:
    # u_{m-1} = M[0,0] * t_0 + M[0,1]
    # u_{m-2} = M[1,0] * t_0 + M[1,1]

    # And the EC constraints:
    # P_1 = t_0 * P_0 (or u_1 * P_0)
    # P_{m-1} = u_{m-1} * P_0
    # P_{m-2} = u_{m-2} * P_0

    # Substituting:
    # P_{m-1} = (M[0,0] * t_0 + M[0,1]) * P_0 = M[0,0] * t_0 * P_0 + M[0,1] * P_0
    #         = M[0,0] * P_1 + M[0,1] * P_0

    # Similarly:
    # P_{m-2} = M[1,0] * P_1 + M[1,1] * P_0

    print("\n=== Verifying derived EC identities ===")

    m = len(signatures)
    print(f"m = {m} signatures")

    # Check: P_{m-1} = M[0,0] * P_1 + M[0,1] * P_0
    P_computed = int(M[0,0]) * P_points[1] + int(M[0,1]) * P_points[0]
    print(f"P_{m-1} = M[0,0] * P_1 + M[0,1] * P_0:")
    print(f"  Computed: {P_computed}")
    print(f"  Actual:   {P_points[m-1]}")
    print(f"  Match: {P_computed == P_points[m-1]}")

    # Check: P_{m-2} = M[1,0] * P_1 + M[1,1] * P_0
    P_computed2 = int(M[1,0]) * P_points[1] + int(M[1,1]) * P_points[0]
    print(f"P_{m-2} = M[1,0] * P_1 + M[1,1] * P_0:")
    print(f"  Computed: {P_computed2}")
    print(f"  Actual:   {P_points[m-2]}")
    print(f"  Match: {P_computed2 == P_points[m-2]}")

    # Now here's the key insight:
    # We have two equations:
    # P_1 = t_0 * P_0
    # P_{m-1} = M[0,0] * t_0 * P_0 + M[0,1] * P_0 = (M[0,0] * t_0 + M[0,1]) * P_0

    # From the first: t_0 = ECDLP(P_1, P_0)
    # From the second: P_{m-1} - M[0,1] * P_0 = M[0,0] * t_0 * P_0 = M[0,0] * P_1

    # Let's verify: P_{m-1} - M[0,1] * P_0 = M[0,0] * P_1
    lhs = P_points[m-1] - int(M[0,1]) * P_points[0]
    rhs = int(M[0,0]) * P_points[1]
    print(f"\nVerify P_{m-1} - M[0,1] * P_0 = M[0,0] * P_1:")
    print(f"  LHS: {lhs}")
    print(f"  RHS: {rhs}")
    print(f"  Match: {lhs == rhs}")

    # IMPORTANT: This identity should ALWAYS hold (by the linear recurrence)
    # It doesn't help us find t_0 directly

    # But here's another idea: use x directly!
    # We have P_i = s_i*G - r_i*Q = s_i*G - r_i*x*G = (s_i - r_i*x)*G
    # So P_i is a scalar multiple of G with scalar (s_i - r_i*x)

    # From the constraint A*P_{i+2} + B*P_{i+1} + D*P_i = O:
    # A*(s_{i+2} - r_{i+2}*x)*G + B*(s_{i+1} - r_{i+1}*x)*G + D*(s_i - r_i*x)*G = O
    # (A*(s_{i+2} - r_{i+2}*x) + B*(s_{i+1} - r_{i+1}*x) + D*(s_i - r_i*x))*G = O

    # Since G has order n (prime), this means:
    # A*(s_{i+2} - r_{i+2}*x) + B*(s_{i+1} - r_{i+1}*x) + D*(s_i - r_i*x) = 0 (mod n)

    # Expanding:
    # A*s_{i+2} - A*r_{i+2}*x + B*s_{i+1} - B*r_{i+1}*x + D*s_i - D*r_i*x = 0
    # A*s_{i+2} + B*s_{i+1} + D*s_i = x*(A*r_{i+2} + B*r_{i+1} + D*r_i)
    # x = (A*s_{i+2} + B*s_{i+1} + D*s_i) / (A*r_{i+2} + B*r_{i+1} + D*r_i)

    print("\n=== EUREKA! Deriving x directly ===")

    # Let's compute x from each constraint
    x_values = []
    for i, (A, B, D) in enumerate(constraints):
        r_i, s_i = signatures[i]
        r_i1, s_i1 = signatures[i+1]
        r_i2, s_i2 = signatures[i+2]

        numerator = (A*s_i2 + B*s_i1 + D*s_i) % n
        denominator = (A*r_i2 + B*r_i1 + D*r_i) % n

        if denominator == 0:
            print(f"  Constraint {i}: denominator is 0!")
            continue

        x_candidate = (numerator * pow(int(denominator), -1, n)) % n
        x_values.append(x_candidate)

        if i < 5:
            print(f"  Constraint {i}: x = {x_candidate}")

    # Check if all x values are the same
    if len(set(x_values)) == 1:
        x_found = x_values[0]
        print(f"\nAll constraints give the same x!")
        print(f"x = {x_found}")

        # Verify: x*G should equal Q
        Q_check = int(x_found) * G
        print(f"Verifying x*G = Q...")
        print(f"  x*G = {Q_check}")
        print(f"  Q   = {Q}")
        print(f"  Match: {Q_check == Q}")

        if Q_check == Q:
            print("\n*** SUCCESS! Found the private key x! ***")
            print(f"x = {x_found}")
    else:
        print(f"\nMultiple different x values found: {len(set(x_values))} unique values")
        print(f"First 5: {x_values[:5]}")
else:
    print("\nSome constraints failed! Check the algebra.")
