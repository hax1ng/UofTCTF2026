#!/usr/bin/env python3
"""
Clean solver: Use Yes/No for lower 50 bits, timing for upper 50 bits.

Query for bit i:
  ((x // 2^i) % 2) * 2^(((x // 2^(i+50)) % 2) * scale)

- Yes/No tells us bit[i] (0 → No, 1 → Yes)
- Timing tells us bit[i+50] (fast → 0, slow → 1)
"""

from pwn import *
import time

context.log_level = 'warning'

SCALE = 20000000  # Larger scale for clearer timing difference

def make_op(op, arg1, arg2=None):
    if arg2 is None:
        return {'op': op, 'arg1': arg1}
    return {'op': op, 'arg1': arg1, 'arg2': arg2}

def make_bit_extract(bit_position):
    """(x // 2^bit) % 2"""
    if bit_position == 0:
        return make_op('%', 'x', 2)
    return make_op('%', make_op('/', 'x', 2**bit_position), 2)

def make_query(lower_bit, upper_bit, scale):
    """
    ((x // 2^lower_bit) % 2) * 2^(((x // 2^upper_bit) % 2) * scale)

    - Returns 0 (No) if lower_bit is 0
    - Returns non-zero (Yes) if lower_bit is 1
    - Timing is slow if upper_bit is 1
    """
    lower_extract = make_bit_extract(lower_bit)
    upper_extract = make_bit_extract(upper_bit)
    timing_expr = make_op('**', 2, make_op('*', upper_extract, scale))
    return make_op('*', lower_extract, timing_expr)

def send_query(io, expr):
    io.recvuntil(b'): ')
    start = time.time()
    io.sendline(repr(expr).encode())
    response = io.recvline().decode().strip()
    elapsed = time.time() - start
    return response == "Yes!", elapsed

def main():
    io = remote('35.231.13.90', 5000)

    lower_bits = []  # bits 0-49 from Yes/No
    upper_bits = []  # bits 50-99 from timing

    timing_threshold = 0.5  # With scale=20M, should be ~2s for bit=1

    print("[*] Running 50 queries to extract all 100 bits...")

    for i in range(50):
        lower_bit_pos = i
        upper_bit_pos = i + 50

        expr = make_query(lower_bit_pos, upper_bit_pos, SCALE)
        is_yes, elapsed = send_query(io, expr)

        lower_bits.append(1 if is_yes else 0)
        upper_bits.append(1 if elapsed > timing_threshold else 0)

        print(f"[{i+1:2d}/50] time={elapsed:.3f}s -> lower[{lower_bit_pos:2d}]={lower_bits[-1]}, upper[{upper_bit_pos:2d}]={upper_bits[-1]}")

    # Reconstruct x
    lower_value = sum(bit * (2**i) for i, bit in enumerate(lower_bits))
    upper_value = sum(bit * (2**i) for i, bit in enumerate(upper_bits))

    guess = lower_value + (upper_value << 50)

    print(f"\n[*] Lower 50 bits: {lower_value}")
    print(f"[*] Upper 50 bits: {upper_value}")
    print(f"[*] Final guess: {guess}")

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
