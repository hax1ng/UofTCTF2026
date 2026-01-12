#!/usr/bin/env python3
"""
Parallel counter search using multiprocessing.
"""

from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import multiprocessing as mp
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

# Pre-compute values
r0, s0 = signatures[0]
r1, s1 = signatures[1]
r2, s2 = signatures[2]

def search_range(args):
    """Search a range of counter values."""
    start, end, z_val, n_val, c_val, sigs = args
    r0, s0 = sigs[0]
    r1, s1 = sigs[1]
    r2, s2 = sigs[2]

    for cnt in range(start, end):
        # Compute k values
        k0 = h(str(cnt))
        k1 = h(str(cnt + c_val))

        # Compute x from each signature
        x0 = compute_x_from_k(k0, r0, s0, z_val, n_val)
        x1 = compute_x_from_k(k1, r1, s1, z_val, n_val)

        if x0 is None or x1 is None:
            continue

        # Check if they match
        if x0 == x1:
            # Double-check with signature 2
            k2 = h(str(cnt + 2*c_val))
            x2 = compute_x_from_k(k2, r2, s2, z_val, n_val)

            if x2 == x0:
                return (cnt, x0)

    return None

def main():
    print("=== Parallel Counter Search ===")
    print(f"Using {mp.cpu_count()} CPUs")

    # Search parameters
    max_cnt = 500_000_000  # 500 million
    chunk_size = 5_000_000  # 5 million per chunk

    # Create chunks
    chunks = []
    for start in range(0, max_cnt, chunk_size):
        end = min(start + chunk_size, max_cnt)
        chunks.append((start, end, z, n, c, signatures[:3]))

    print(f"Searching cnt in [0, {max_cnt}) with {len(chunks)} chunks...")

    start_time = time.time()

    with mp.Pool(processes=mp.cpu_count()) as pool:
        for i, result in enumerate(pool.imap_unordered(search_range, chunks)):
            if result is not None:
                cnt, x = result
                elapsed = time.time() - start_time
                print(f"\n*** FOUND! (in {elapsed:.1f}s) ***")
                print(f"cnt = {cnt}")
                print(f"x = {x}")

                # Verify with more signatures
                print("\nVerifying with 10 signatures...")
                all_match = True
                for j in range(min(10, len(signatures))):
                    kj = h(str(cnt + j*c))
                    rj, sj = signatures[j]
                    xj = compute_x_from_k(kj, rj, sj, z, n)
                    if xj != x:
                        all_match = False
                        print(f"  Signature {j}: MISMATCH")
                        break
                    print(f"  Signature {j}: OK")

                if all_match:
                    print("\n*** VERIFIED! ***")

                    # Decrypt the flag
                    cnt_exchange = (cnt + 50 * c) % (2**256)
                    k_exchange = h(str(cnt_exchange))

                    print(f"\nExchange counter: {cnt_exchange}")
                    print(f"k_exchange: {k_exchange}")

                    # Write values for Sage decryption
                    with open('found_values.py', 'w') as f:
                        f.write(f"cnt = {cnt}\n")
                        f.write(f"x = {x}\n")
                        f.write(f"cnt_exchange = {cnt_exchange}\n")
                        f.write(f"k_exchange = {k_exchange}\n")

                    print("Saved to found_values.py")
                    print("\nRun the Sage decryption script to get the flag.")

                pool.terminate()
                return

            if i > 0 and i % 10 == 0:
                elapsed = time.time() - start_time
                checked = (i + 1) * chunk_size
                rate = checked / elapsed
                print(f"  Checked {checked/1e6:.0f}M values ({rate/1e6:.2f}M/s)...")

    elapsed = time.time() - start_time
    print(f"\nNot found in range [0, {max_cnt}) after {elapsed:.1f}s")

if __name__ == '__main__':
    main()
