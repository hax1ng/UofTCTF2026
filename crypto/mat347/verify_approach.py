#!/usr/bin/env python3
"""
Verify our mathematical approach is correct.
Check if the derived x values would actually match if we had the right cnt.
"""

from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
import sys

# Load data
exec(open('data.py').read())

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def mod_inverse(a, m):
    return pow(a, -1, m)

print("=== Verifying Mathematical Approach ===")
print(f"n = {n}")
print(f"z = {z}")
print(f"c = {c}")
print(f"Number of signatures: {len(signatures)}")

# The buggy ECDSA formula: s = k^(-1)*z + x*r
# Rearranging: s*k = z + x*r*k
#              k*(s - x*r) = z
#              k = z / (s - x*r)  [if s != x*r]
#
# For signature to be valid: (k*G).x = r
# So: k = ECDLP(R, G) where R is point with x-coord r
#
# Our derived formula: x = (s*k - z) / (r*k) mod n

# Let's check what z is
print(f"\nz = h('{chr(ord('a'))}') = {h('a')}")
print(f"z from data = {z}")
print(f"Match: {h('a') == z}")

# Check c value
expected_c = 1 + h("a")
print(f"\nc = 1 + h('a') = {expected_c}")
print(f"c from data = {c}")
print(f"Match: {expected_c == c}")

# What's h("0")?
print(f"\nh('0') = {h('0')}")
print(f"h('1') = {h('1')}")

# What would k_0, k_1 be if cnt = 0?
print("\n=== If cnt = 0 ===")
cnt = 0
k0 = h(str(cnt))
k1 = h(str(cnt + c))
print(f"k_0 = h('{cnt}') = {k0}")
print(f"k_1 = h('{cnt + c}') = ... (input is ~2^256)")

# The signature r value should be (k*G).x
# Let's see what r values we have
r0, s0 = signatures[0]
r1, s1 = signatures[1]
print(f"\nSignature 0: r = {r0}")
print(f"Signature 1: r = {r1}")

# For the correct cnt, we should have:
# x_from_sig0 = x_from_sig1 = ... = x (the private key)

# Let me check if maybe the private key x could be derived differently
# From s = k^(-1)*z + x*r, we get:
# x*r = s - k^(-1)*z
# x = (s - k^(-1)*z) / r = (s*k - z) / (r*k)

# But here's the key insight:
# If we knew k, we could compute x directly!
# And if x*G = Q, we can verify.

# Alternative: use EC operations
# s*R - z*G = k*s*G - z*G = k*(s*G - (z/k)*G) = ???
# Actually: s*R - z*G = s*k*G - z*G = (s*k - z)*G
# And: x*r*R = x*r*k*G
#
# From k*(s - x*r) = z:
# s*k - x*r*k = z
# (s*k - z)/k = x*r
# s*k - z = x*r*k
# So: (s*k - z)*G = x*r*k*G = x*r*R

# This means: s*R - z*G = x*(r*R)
# Or: (s*R - z*G) / (r*R) = x (in ECDLP terms)

print("\n=== Key Insight ===")
print("For signature i with (r_i, s_i):")
print("  s_i*R_i - z*G = x * (r_i*R_i)")
print("This is ECDLP between two known EC points!")
print("But on P-256, ECDLP is hard...")

# Unless there's some structure we can exploit
# Let's check the sizes of our values

print("\n=== Value sizes ===")
print(f"n bits: {n.bit_length()}")
print(f"z bits: {z.bit_length()}")
print(f"r_0 bits: {r0.bit_length()}")
print(f"s_0 bits: {s0.bit_length()}")

# Check if any of our values have special structure
print("\n=== Looking for special structure ===")

# Check if z divides n or has simple relationship
print(f"n mod z: {n % z}")
print(f"z mod 2: {z % 2}")
print(f"gcd(z, n): {__import__('math').gcd(z, n)}")

# Check signature values
for i in range(3):
    r, s = signatures[i]
    print(f"\nSignature {i}:")
    print(f"  r mod 2: {r % 2}")
    print(f"  s mod 2: {s % 2}")
    print(f"  gcd(r, n): {__import__('math').gcd(r, n)}")
    print(f"  gcd(s, n): {__import__('math').gcd(s, n)}")

# Maybe the attack is about using the relationship between consecutive k values
print("\n=== Consecutive k relationship ===")
print("k_{i+1} = h(str(cnt + (i+1)*c))")
print("k_i     = h(str(cnt + i*c))")
print("These are NOT algebraically related (SHA256 is pseudorandom)")
print("")
print("BUT: If cnt is known, we can compute all k_i values!")
print("And then: x = (s_i*k_i - z) / (r_i*k_i) for any i")

# The only attack that works is brute-forcing cnt
# Unless there's a clever lattice trick...

print("\n=== Lattice possibility ===")
print("The 'modules' hint suggests lattices.")
print("But I don't see an obvious lattice structure here.")
print("")
print("In standard ECDSA nonce attacks, we have:")
print("  k < B for some small bound B")
print("  This gives: s*k = z + x*r (mod n), with k small")
print("  Lattice: find small k in s*k - x*r = z (mod n)")
print("")
print("Here, k values are SHA256 outputs - full 256 bits, no bias.")
print("The structure is: k_i = h(str(cnt + i*c))")
print("This is NOT a lattice-exploitable bias.")

# Maybe the attack is purely algebraic?
print("\n=== Trying algebraic approach ===")
print("From two signatures:")
print("  k_0*(s_0 - x*r_0) = z")
print("  k_1*(s_1 - x*r_1) = z")
print("")
print("So: k_0*(s_0 - x*r_0) = k_1*(s_1 - x*r_1)")
print("  => k_0*s_0 - k_0*x*r_0 = k_1*s_1 - k_1*x*r_1")
print("  => k_0*s_0 - k_1*s_1 = x*(k_0*r_0 - k_1*r_1)")
print("")
print("If k_0*r_0 != k_1*r_1, then:")
print("  x = (k_0*s_0 - k_1*s_1) / (k_0*r_0 - k_1*r_1)")
print("")
print("But we don't know k_0 and k_1!")
