#!/usr/bin/env python3
from pwn import *
import json

# context.log_level = 'debug'

def make_comparison(op, arg1, arg2):
    return {'op': op, 'arg1': arg1, 'arg2': arg2}

def make_bit_check(bit_position):
    """Check if bit at position is 1: (x // 2**bit) % 2 > 0"""
    # (x / 2^bit) % 2
    divisor = 2 ** bit_position
    expr = make_comparison('%',
                           make_comparison('/', 'x', divisor),
                           2)
    return expr

def make_range_check(threshold):
    """Check if x >= threshold"""
    return make_comparison('>=', 'x', threshold)

def connect():
    return remote('35.231.13.90', 5000)

def send_expr(io, expr):
    io.recvuntil(b'): ')
    io.sendline(repr(expr).encode())
    response = io.recvline().decode().strip()
    return response == "Yes!"

def main():
    io = connect()

    # Binary search approach - can only get 50 bits
    # Let's try extracting bits directly
    low = 0
    high = 2**100

    print(f"[*] Starting binary search in range [0, 2^100]")

    for i in range(50):
        mid = (low + high) // 2
        expr = make_range_check(mid)
        result = send_expr(io, expr)

        if result:  # x >= mid
            low = mid
        else:  # x < mid
            high = mid

        print(f"[{i+1}/50] Query mid={mid}, result={result}, range size=2^{(high-low).bit_length()}")

    # After 50 queries, we have narrowed down to a range of 2^50 values
    print(f"[*] Final range: [{low}, {high})")
    print(f"[*] Range size: {high - low}")

    # We need to guess one number from this range
    # Try the midpoint
    guess = (low + high) // 2

    io.recvuntil(b'Guess the number: ')
    io.sendline(str(guess).encode())

    result = io.recvline().decode()
    print(f"[*] Result: {result}")

    if "flag" in result.lower() or "Yay" in result:
        flag = io.recvline().decode()
        print(f"[+] Flag: {flag}")

    io.close()

if __name__ == "__main__":
    main()
