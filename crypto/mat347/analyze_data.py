#!/usr/bin/env python3
"""
Analyze signature data for patterns
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long

import data

n = data.n
p = data.p
z = data.z
c = data.c
signatures = data.signatures
Qx = data.Qx
Qy = data.Qy

print(f"Number of signatures: {len(signatures)}")
print(f"z = SHA256('a') = {z}")
print(f"c = 1 + z = {c}")
print(f"n = {n}")
print(f"p = {p}")

# Check r values
print("\n=== Analyzing r values ===")
r_values = [r for r, s in signatures]
s_values = [s for r, s in signatures]

print(f"Min r: {min(r_values)}")
print(f"Max r: {max(r_values)}")
print(f"Unique r values: {len(set(r_values))}")

# Check if any r values are small
small_r = [r for r in r_values if r < 2**100]
print(f"r values < 2^100: {len(small_r)}")

# Check differences between consecutive r values
print("\n=== r value differences ===")
for i in range(min(5, len(signatures)-1)):
    diff = (r_values[i+1] - r_values[i]) % n
    print(f"r[{i+1}] - r[{i}] = {diff}")

# Check if any r values are related
print("\n=== Checking for r value relationships ===")
for i in range(len(signatures)):
    for j in range(i+1, min(i+5, len(signatures))):
        # Check if r_j = n - r_i
        if r_values[j] == n - r_values[i]:
            print(f"Found: r[{j}] = n - r[{i}]")
        # Check if r_j = p - r_i
        if r_values[j] == p - r_values[i]:
            print(f"Found: r[{j}] = p - r[{i}]")
        # Check ratio
        if r_values[j] != 0:
            ratio = r_values[i] * pow(r_values[j], -1, n) % n
            if ratio < 1000 or ratio > n - 1000:
                print(f"Small ratio: r[{i}]/r[{j}] = {ratio}")

# Cross-products (x-independent)
print("\n=== Cross products A_ij = s_i*r_j - s_j*r_i (mod n) ===")
for i in range(3):
    for j in range(i+1, 4):
        r_i, s_i = signatures[i]
        r_j, s_j = signatures[j]
        A_ij = (s_i * r_j - s_j * r_i) % n
        print(f"A[{i},{j}] = {A_ij}")

# Check the relationship: A_ij = z * (r_j*k_j - r_i*k_i) / (k_i * k_j)
# This is x-independent but involves k values

# Try to find patterns in s values
print("\n=== Analyzing s values ===")
print(f"Min s: {min(s_values)}")
print(f"Max s: {max(s_values)}")

# Check s values for special properties
for i, (r, s) in enumerate(signatures[:5]):
    # s = z/k + x*r
    # s*k - z = x*r*k
    print(f"Sig {i}: r={r}, s={s}")
    print(f"  s/r mod n = {s * pow(r, -1, n) % n}")
    print(f"  z/s mod n = {z * pow(s, -1, n) % n}")

# The key insight: for buggy ECDSA, P_i = s_i*G - r_i*Q = (z/k_i)*G
# So all P_i are scalar multiples of G, with scalars z/k_i

print("\n=== Computing scalars z/k_i would give us ===")
# If we knew z/k_i, we could solve for x using:
# x = (s_i - z/k_i) / r_i = (s_i*k_i - z) / (r_i*k_i)

# The challenge: we don't know k_i

# What if we try some special k values?
print("\n=== Testing special k values ===")
def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

# Test if k_0 corresponds to a small counter
for cnt in range(100):
    k = h(str(cnt))
    # Check if this k would produce r_0
    # We need to compute k*G and check x-coordinate
    # This requires EC arithmetic...
    pass

print("(EC verification requires sage or specialized library)")

# Compute what we CAN compute:
# For any two signatures, (s_i - x*r_i)/(s_j - x*r_j) = k_j/k_i
# This is a Mobius transformation in x

# If we try x = 0:
print("\n=== What if x = 0? ===")
for i, (r, s) in enumerate(signatures[:3]):
    y_i_if_x_0 = s  # s - 0*r = s
    k_i_if_x_0 = z * pow(s, -1, n) % n  # k = z/y = z/s
    print(f"If x=0, sig {i}: k = {k_i_if_x_0}")

# What if x = z?
print("\n=== What if x = z? ===")
for i, (r, s) in enumerate(signatures[:3]):
    y_i_if_x_z = (s - z*r) % n
    if y_i_if_x_z != 0:
        k_i_if_x_z = z * pow(y_i_if_x_z, -1, n) % n
        print(f"If x=z, sig {i}: k = {k_i_if_x_z}")
    else:
        print(f"If x=z, sig {i}: y=0, undefined")

print("\nDone analyzing data")
