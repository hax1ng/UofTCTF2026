#!/usr/bin/env python3
"""
Smart counter search - try special values and patterns.
"""

from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
import sys
import time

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
        ki = h(str(cnt + i*c))
        ri, si = signatures[i]
        xi = compute_x_from_k(ki, ri, si, z, n)
        if xi is None:
            return None
        x_vals.append(xi)

    # Check all x values are the same
    if len(set(x_vals)) == 1:
        return x_vals[0]
    return None

r0, s0 = signatures[0]
r1, s1 = signatures[1]

print("=== Smart Counter Search ===")
print(f"c = {c}")
print(f"c bits = {c.bit_length()}")
print()

# Try special values
special_values = [
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10,
    42, 100, 123, 256, 512, 1000, 1024,
    0xdeadbeef, 0xcafebabe, 0x1337,
    n, n-1, n-2,
    p, p-1, p-2,
    2**32, 2**64, 2**128,
    2**32-1, 2**64-1, 2**128-1,
]

# Also try values based on z and c
special_values.extend([
    z, z-1, z+1,
    c, c-1, c+1,
    z % (2**32), c % (2**32),
    h("0"), h("1"), h("a"),
])

# Try negative values (large positive mod 2^256)
mod = 2**256
for small in [1, 2, 3, 10, 100, 1000]:
    special_values.append((mod - small) % mod)

print(f"Testing {len(special_values)} special values...")
for cnt in special_values:
    x = verify_cnt(cnt)
    if x is not None:
        print(f"*** FOUND! cnt = {cnt}, x = {x}")
        break
else:
    print("No special value worked")

# Search ranges
print("\nSearching ranges...")

def search_range(start, end, desc):
    print(f"  {desc}: [{start}, {end})...")
    t0 = time.time()
    for cnt in range(start, end):
        x = verify_cnt(cnt, 3)  # Quick check with 3 sigs
        if x is not None:
            # Verify with more
            x_full = verify_cnt(cnt, 10)
            if x_full is not None:
                print(f"  *** FOUND! cnt = {cnt}, x = {x_full}")
                return cnt, x_full
    print(f"    Not found ({time.time()-t0:.1f}s)")
    return None, None

# Search small values first
cnt, x = search_range(0, 1_000_000, "Small positive")
if cnt is None:
    cnt, x = search_range(1_000_000, 10_000_000, "1M-10M")
if cnt is None:
    cnt, x = search_range(10_000_000, 100_000_000, "10M-100M")

# Try around powers of 2
if cnt is None:
    for power in [32, 64, 96, 128]:
        base = 2**power
        cnt, x = search_range(base - 100000, base + 100000, f"Around 2^{power}")
        if cnt is not None:
            break

# Try around c
if cnt is None:
    cnt, x = search_range(c - 100000, c + 100000, "Around c")

# Try around z
if cnt is None:
    cnt, x = search_range(z - 100000, z + 100000, "Around z")

if cnt is not None:
    print(f"\n*** SUCCESS ***")
    print(f"cnt = {cnt}")
    print(f"x = {x}")

    # Save for Sage decryption
    cnt_exchange = (cnt + 50 * c) % (2**256)
    k_exchange = h(str(cnt_exchange))

    with open('found_values.py', 'w') as f:
        f.write(f"cnt = {cnt}\n")
        f.write(f"x = {x}\n")
        f.write(f"cnt_exchange = {cnt_exchange}\n")
        f.write(f"k_exchange = {k_exchange}\n")

    print(f"\ncnt_exchange = {cnt_exchange}")
    print(f"k_exchange = {k_exchange}")
    print("Saved to found_values.py")
else:
    print("\n*** NOT FOUND ***")
    print("Counter might have unusual structure.")
