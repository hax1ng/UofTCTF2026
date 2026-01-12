#!/usr/bin/env python3
"""
Dual-channel solver v3: Fixed offset calculation.

Bug fix: offset = (L - (low % 2^50)) % 2^50, not (L - low) % 2^50
"""

from pwn import *
import time

context.log_level = 'warning'

MASK_50 = (1 << 50) - 1  # Lower 50 bits mask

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
    timing_threshold = 0.3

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
    L = sum(bit * (2**i) for i, bit in enumerate(lower_bits))

    # FIXED: offset calculation using low % 2^50
    low_lower_50 = low & MASK_50  # same as low % 2^50
    offset = (L - low_lower_50) & MASK_50  # same as (L - low_lower_50) % 2^50
    guess = low + offset

    print(f"\n[*] Binary search range: [{low}, {high})")
    print(f"[*] Range size: {high - low}")
    print(f"[*] Lower 50 bits of x (L): {L}")
    print(f"[*] Lower 50 bits of low: {low_lower_50}")
    print(f"[*] Offset: {offset}")
    print(f"[*] Final guess: {guess}")
    print(f"[*] Guess lower 50 bits: {guess & MASK_50}")
    print(f"[*] L matches guess lower 50? {(guess & MASK_50) == L}")

    # Verify guess is in range
    if not (low <= guess < high):
        print(f"[!] WARNING: guess not in range, trying adjustment...")
        # Try guess + or - 2^50
        if guess < low:
            guess = guess + (1 << 50)
        else:
            guess = guess - (1 << 50)
        print(f"[*] Adjusted guess: {guess}")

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
