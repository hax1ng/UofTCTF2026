#!/usr/bin/env python3
"""
Dual-channel solver v2: Fixed bit reconstruction.

The key insight:
- Binary search narrows x to a range [low, high) of size 2^50
- Timing extracts the lower 50 bits of x (call it L)
- Within [low, high), each lower-50-bit pattern appears exactly once
- So: x = low + ((L - low) mod 2^50)
"""

from pwn import *
import time

context.log_level = 'warning'

def make_op(op, arg1, arg2=None):
    if arg2 is None:
        return {'op': op, 'arg1': arg1}
    return {'op': op, 'arg1': arg1, 'arg2': arg2}

def make_bit_extract(bit_position):
    """Extract bit at position: (x // 2^bit) % 2"""
    if bit_position == 0:
        return make_op('%', 'x', 2)
    return make_op('%', make_op('/', 'x', 2**bit_position), 2)

def make_dual_query(mid, bit_position, scale=10000000):
    """
    Query that gives both:
    - Yes/No for binary search (x >= mid)
    - Timing for bit extraction (bit at bit_position)
    """
    comparison = make_op('>=', 'x', mid)
    bit_value = make_bit_extract(bit_position)
    timing_expr = make_op('**', 2, make_op('*', bit_value, scale))
    return make_op('*', comparison, timing_expr)

def send_query(io, expr):
    io.recvuntil(b'): ')
    start = time.time()
    io.sendline(repr(expr).encode())
    response = io.recvline().decode().strip()
    elapsed = time.time() - start
    return response == "Yes!", elapsed

def main():
    io = remote('35.231.13.90', 5000)

    low = 0
    high = 2**100

    lower_bits = [None] * 50
    timing_threshold = 0.3  # Better threshold based on observed data

    print("[*] Running 50 dual queries...")

    for i in range(50):
        mid = (low + high) // 2
        bit_to_check = i

        expr = make_dual_query(mid, bit_to_check, scale=10000000)
        is_yes, elapsed = send_query(io, expr)

        # Binary search update
        if is_yes:
            low = mid
        else:
            high = mid

        # Timing-based bit extraction
        lower_bits[bit_to_check] = 1 if elapsed > timing_threshold else 0

        bit_char = '1' if lower_bits[bit_to_check] else '0'
        print(f"[{i+1:2d}/50] is_yes={is_yes}, time={elapsed:.3f}s -> bit[{bit_to_check:2d}]={bit_char}")

    # Reconstruct x
    # L = lower 50 bits from timing
    L = sum(bit * (2**i) for i, bit in enumerate(lower_bits))

    # x is in [low, high) with high - low = 2^50
    # x mod 2^50 = L
    # x = low + ((L - low) mod 2^50)
    offset = (L - low) % (2**50)
    guess = low + offset

    print(f"\n[*] Binary search range: [{low}, {high})")
    print(f"[*] Range size: {high - low} (should be 2^50 = {2**50})")
    print(f"[*] Lower 50 bits (L): {L}")
    print(f"[*] L in binary (first 20 bits): {bin(L)[:22]}...")
    print(f"[*] Offset: {offset}")
    print(f"[*] Final guess: {guess}")

    # Verify guess is in range
    if not (low <= guess < high):
        print(f"[!] WARNING: guess {guess} not in range [{low}, {high})")
        # This shouldn't happen with correct logic

    io.recvuntil(b'Guess the number: ')
    io.sendline(str(guess).encode())

    result = io.recvline().decode()
    print(f"[*] Result: {result}")

    if "flag" in result.lower() or "Yay" in result:
        flag_line = io.recvline().decode()
        print(f"[+] Flag: {flag_line}")

    io.close()

if __name__ == "__main__":
    main()
