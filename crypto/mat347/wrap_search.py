#!/usr/bin/env python3
"""
Search for counter values where some counter value wraps to small.

Key insight: cnt values are computed mod 2^256.
If cnt_0 + 50*c wraps to a small value, that small value determines k_exchange.

We search for cnt_0 such that (cnt_0 + 50*c) % 2^256 is small.
This means cnt_0 = (small - 50*c) % 2^256.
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

def mod_inverse(a, m):
    return pow(a, -1, m)

def compute_x_from_k(k, r, s, z, n):
    """Compute x = (s*k - z) / (k*r) mod n"""
    numerator = (s * k - z) % n
    denominator = (k * r) % n
    if denominator == 0:
        return None
    return (numerator * mod_inverse(denominator, n)) % n

def verify_cnt(cnt, num_check=5):
    """Check if cnt produces consistent x across signatures."""
    x_vals = []
    for i in range(num_check):
        ki = h(str((cnt + i*c) % mod))
        ri, si = signatures[i]
        xi = compute_x_from_k(ki, ri, si, z, n)
        if xi is None:
            return None
        x_vals.append(xi)

    if len(set(x_vals)) == 1:
        return x_vals[0]
    return None

mod = 2**256

print("=== Wraparound Counter Search ===")
print(f"c = {c}")
print(f"50*c mod 2^256 = {(50*c) % mod}")
print()

# Strategy: For each small value, compute what cnt_0 would need to be
# for (cnt_0 + 50*c) % 2^256 = small
# => cnt_0 = (small - 50*c) % 2^256

print("Searching for cnt_0 such that exchange counter is small...")
fifty_c = (50 * c) % mod

for small in range(10000000):
    if small % 1000000 == 0 and small > 0:
        print(f"  Checked exchange counter up to {small}...")

    # What cnt_0 would give this exchange counter?
    cnt_0 = (small - fifty_c) % mod

    # Verify with signatures
    x = verify_cnt(cnt_0, 3)
    if x is not None:
        x_full = verify_cnt(cnt_0, 10)
        if x_full is not None:
            print(f"\n*** FOUND! ***")
            print(f"Exchange counter (small): {small}")
            print(f"cnt_0 = {cnt_0}")
            print(f"x = {x_full}")

            k_exchange = h(str(small))
            print(f"k_exchange = {k_exchange}")
            break
else:
    print("Not found with small exchange counter")

# Also try: what if some INTERMEDIATE counter is small?
print("\nSearching for cnt_0 such that some intermediate counter is small...")
for offset in range(50):
    offset_c = (offset * c) % mod
    print(f"  Checking offset {offset}...")

    for small in range(1000000):
        cnt_0 = (small - offset_c) % mod

        x = verify_cnt(cnt_0, 3)
        if x is not None:
            x_full = verify_cnt(cnt_0, 10)
            if x_full is not None:
                print(f"\n*** FOUND! ***")
                print(f"Intermediate counter at offset {offset} (small): {small}")
                print(f"cnt_0 = {cnt_0}")
                print(f"x = {x_full}")

                # Compute exchange counter
                exchange_cnt = (cnt_0 + 50 * c) % mod
                k_exchange = h(str(exchange_cnt))
                print(f"Exchange counter: {exchange_cnt}")
                print(f"k_exchange = {k_exchange}")

                # Save values
                with open('found_values.py', 'w') as f:
                    f.write(f"cnt = {cnt_0}\n")
                    f.write(f"x = {x_full}\n")
                    f.write(f"cnt_exchange = {exchange_cnt}\n")
                    f.write(f"k_exchange = {k_exchange}\n")
                print("Saved to found_values.py")

                sys.exit(0)

print("\nNo small counter found in any position")
