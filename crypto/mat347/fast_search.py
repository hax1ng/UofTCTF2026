#!/usr/bin/env python3
"""
Fast counter search for buggy ECDSA.

Key insight: For the correct cnt, both signatures should give the SAME x.
From signature i: x = (s_i*k_i - z) / (k_i*r_i) mod n

We can check consistency using just modular arithmetic (fast),
then verify the winner with EC operations.
"""

from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import sys

# Load data
exec(open('data.py').read())

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

print("=== Fast Counter Search ===")
print(f"n = {n}")
print(f"z = {z}")
print(f"c = {c}")
print(f"Loaded {len(signatures)} signatures")

r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

print(f"\nSignature 0: r={r0}, s={s0}")
print(f"Signature 1: r={r1}, s={s1}")
print(f"Signature 2: r={r2}, s={s2}")

def mod_inverse(a, m):
    return pow(a, -1, m)

def compute_x_from_k(k, r, s, z, n):
    """Compute x = (s*k - z) / (k*r) mod n"""
    numerator = (s * k - z) % n
    denominator = (k * r) % n
    if denominator == 0:
        return None
    return (numerator * mod_inverse(denominator, n)) % n

# Search for cnt
print("\nSearching for cnt...")

# The counter progression for signing same message "a":
# k_0 = h(str(cnt))
# k_1 = h(str(cnt + c))
# k_2 = h(str(cnt + 2*c))

found = False
batch_size = 1000000

for batch_start in range(0, 100000000, batch_size):
    print(f"  Checking cnt in [{batch_start}, {batch_start + batch_size})...")

    for cnt in range(batch_start, batch_start + batch_size):
        # Compute k values
        k0 = h(str(cnt))
        k1 = h(str(cnt + c))

        # Compute x from each signature
        x0 = compute_x_from_k(k0, r0, s0, z, n)
        x1 = compute_x_from_k(k1, r1, s1, z, n)

        if x0 is None or x1 is None:
            continue

        # Check if they match
        if x0 == x1:
            # Double-check with signature 2
            k2 = h(str(cnt + 2*c))
            x2 = compute_x_from_k(k2, r2, s2, z, n)

            if x2 == x0:
                print(f"\n*** FOUND CANDIDATE! ***")
                print(f"cnt = {cnt}")
                print(f"x = {x0}")

                # Verify with more signatures
                all_match = True
                for i in range(min(10, len(signatures))):
                    ki = h(str(cnt + i*c))
                    ri, si = signatures[i]
                    xi = compute_x_from_k(ki, ri, si, z, n)
                    if xi != x0:
                        all_match = False
                        break

                if all_match:
                    print(f"\n*** VERIFIED WITH 10 SIGNATURES! ***")
                    found = True

                    # Decrypt the flag
                    # Need to figure out the exchange counter

                    # For data.py: exchange was at the END after 50 signs
                    # cnt_exchange = cnt + 50*c
                    cnt_exchange = (cnt + 50 * c) % (2**256)
                    k_exchange = h(str(cnt_exchange))

                    print(f"\nExchange counter: {cnt_exchange}")
                    print(f"k_exchange: {k_exchange}")

                    # Compute shared secret = k_exchange * Q
                    # Q = (Qx, Qy) is the public key
                    # We need to compute k*Q on the curve

                    # For this we need Sage or ecdsa library
                    print("\nTo decrypt, need to compute k_exchange * Q on the curve.")
                    print("Running Sage for final decryption...")

                    # Write the found values to a file
                    with open('found_values.py', 'w') as f:
                        f.write(f"cnt = {cnt}\n")
                        f.write(f"x = {x0}\n")
                        f.write(f"cnt_exchange = {cnt_exchange}\n")
                        f.write(f"k_exchange = {k_exchange}\n")

                    print("Saved to found_values.py")
                    break

        if found:
            break
    if found:
        break

if not found:
    print("\ncnt not found in range [0, 100000000)")
    print("Counter might be larger or there's a different attack needed.")
