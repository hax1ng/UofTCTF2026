#!/usr/bin/env python3
from pwn import *
import time
from functools import reduce

def make_op(op, arg1, arg2=None):
    if arg2 is None:
        return {'op': op, 'arg1': arg1}
    return {'op': op, 'arg1': arg1, 'arg2': arg2}

def connect():
    return remote('35.231.13.90', 5000)

def send_expr_timed(io, expr, sample_count=1):
    """Send expression and measure timing"""
    times = []
    for _ in range(sample_count):
        io.recvuntil(b'): ')
        start = time.time()
        io.sendline(repr(expr).encode())
        response = io.recvline()
        elapsed = time.time() - start
        times.append(elapsed)
    return response.decode().strip(), sum(times) / len(times)

def main():
    io = connect()

    # First, let's calibrate by computing 2^(k*100000) for various k
    print("[*] Calibrating timing...")

    calibration = []
    for k in range(10):
        expr = make_op('**', 2, k * 1000000)  # 2^(k*1M)
        result, elapsed = send_expr_timed(io, expr)
        calibration.append(elapsed)
        print(f"  2^{k*1000000}: {elapsed:.3f}s")

    # Now test with x-dependent expression
    # (x % prime) * scale_factor gives us a value we can distinguish by timing
    print("\n[*] Testing x-dependent timing...")

    # Test with different primes
    primes = [2, 3, 5, 7, 11, 13]
    scale = 1000000  # Each unit adds ~100ms

    for p in primes:
        # Compute 2 ** ((x % p) * scale)
        expr = make_op('**', 2, make_op('*', make_op('%', 'x', p), scale))
        result, elapsed = send_expr_timed(io, expr)

        # Estimate x % p from timing
        estimated_residue = round(elapsed / 0.1)  # Rough estimate
        print(f"  x mod {p}: time={elapsed:.3f}s, estimated_residue~{min(estimated_residue, p-1)}")

    # Now try to extract residues more precisely
    print("\n[*] Extracting residues with scaled timing...")

    # Use 500K scale for more precision
    scale = 500000
    residues = {}

    for p in [2, 3, 5, 7, 11, 13, 17, 19, 23]:
        if 50 - len(residues) < 10:  # Save some queries
            break
        expr = make_op('**', 2, make_op('*', make_op('%', 'x', p), scale))
        result, elapsed = send_expr_timed(io, expr)

        # Convert timing to residue
        # Baseline ~0.03s, each 500K exponent adds ~0.06s
        residue = round((elapsed - 0.03) / 0.06)
        residue = max(0, min(residue, p - 1))
        residues[p] = residue
        print(f"  x mod {p} = {residue} (time: {elapsed:.3f}s)")

    io.close()
    print(f"\n[*] Extracted residues: {residues}")

if __name__ == "__main__":
    main()
