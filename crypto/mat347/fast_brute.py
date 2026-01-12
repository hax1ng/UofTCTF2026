#!/usr/bin/env python3
"""
Highly optimized brute force search using gmpy2.
"""

import gmpy2
from gmpy2 import mpz, invert
from hashlib import sha256
import multiprocessing as mp
import time
import sys

# Curve order
n = mpz(0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551)

def bytes_to_long(b):
    return mpz(int.from_bytes(b, 'big'))

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

# Load data
exec(open('data.py').read())

# Convert to gmpy2
z_mpz = mpz(z)
c_mpz = mpz(c)
n_mpz = mpz(n)

# Get first 3 signatures
sigs = [(mpz(r), mpz(s)) for r, s in signatures[:3]]

def compute_x_fast(k, r, s, z_val, n_val):
    """Compute x = (s*k - z) / (k*r) mod n using gmpy2"""
    numer = (s * k - z_val) % n_val
    denom = (k * r) % n_val
    if denom == 0:
        return None
    return (numer * invert(denom, n_val)) % n_val

def search_chunk(args):
    """Search a chunk of counter values."""
    start, end, z_val, c_val, n_val, sigs_data = args
    r0, s0 = sigs_data[0]
    r1, s1 = sigs_data[1]
    r2, s2 = sigs_data[2]

    for cnt_int in range(start, end):
        cnt = mpz(cnt_int)

        # Compute k0, k1
        k0_int = int.from_bytes(sha256(str(cnt_int).encode()).digest(), 'big')
        k1_int = int.from_bytes(sha256(str(cnt_int + int(c_val)).encode()).digest(), 'big')
        k0 = mpz(k0_int)
        k1 = mpz(k1_int)

        # Compute x from first two signatures
        x0 = compute_x_fast(k0, r0, s0, z_val, n_val)
        x1 = compute_x_fast(k1, r1, s1, z_val, n_val)

        if x0 is None or x1 is None:
            continue

        if x0 == x1:
            # Verify with third signature
            k2_int = int.from_bytes(sha256(str(cnt_int + 2*int(c_val)).encode()).digest(), 'big')
            k2 = mpz(k2_int)
            x2 = compute_x_fast(k2, r2, s2, z_val, n_val)

            if x2 == x0:
                return (cnt_int, int(x0))

    return None

def main():
    print("=== Fast Brute Force with gmpy2 ===")
    print(f"Using {mp.cpu_count()} CPUs")

    max_cnt = 1_000_000_000  # 1 billion
    chunk_size = 10_000_000  # 10 million per chunk

    chunks = []
    for start in range(0, max_cnt, chunk_size):
        end = min(start + chunk_size, max_cnt)
        chunks.append((start, end, z_mpz, c_mpz, n_mpz, sigs))

    print(f"Searching cnt in [0, {max_cnt}) with {len(chunks)} chunks...")

    start_time = time.time()

    with mp.Pool(processes=mp.cpu_count()) as pool:
        for i, result in enumerate(pool.imap_unordered(search_chunk, chunks)):
            if result is not None:
                cnt, x = result
                elapsed = time.time() - start_time
                print(f"\n*** FOUND! (in {elapsed:.1f}s) ***")
                print(f"cnt = {cnt}")
                print(f"x = {x}")

                # Save and compute exchange key
                cnt_exchange = (cnt + 50 * int(c_mpz)) % (2**256)
                k_exchange = int.from_bytes(sha256(str(cnt_exchange).encode()).digest(), 'big')

                with open('found_values.py', 'w') as f:
                    f.write(f"cnt = {cnt}\n")
                    f.write(f"x = {x}\n")
                    f.write(f"cnt_exchange = {cnt_exchange}\n")
                    f.write(f"k_exchange = {k_exchange}\n")

                print(f"Exchange counter: {cnt_exchange}")
                print("Saved to found_values.py")
                pool.terminate()
                return

            if i > 0 and i % 5 == 0:
                elapsed = time.time() - start_time
                checked = (i + 1) * chunk_size
                rate = checked / elapsed if elapsed > 0 else 0
                print(f"  Checked {checked/1e6:.0f}M ({rate/1e6:.2f}M/s)...")

    elapsed = time.time() - start_time
    print(f"\nNot found in [0, {max_cnt}) after {elapsed:.1f}s")

if __name__ == '__main__':
    main()
