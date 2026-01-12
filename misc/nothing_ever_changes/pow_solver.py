#!/usr/bin/env python3
"""
kCTF-style Proof of Work solver
Based on https://github.com/google/kctf/blob/v1/docker-images/challenge/pow.py
"""

import base64
import sys

# Try to use gmpy2 for faster computation
try:
    import gmpy2
    HAVE_GMP = True
except ImportError:
    HAVE_GMP = False
    sys.stderr.write("[NOTICE] Running 10x slower, gotta go fast? pip3 install gmpy2\n")

VERSION = 's'
MODULUS = 2**1279 - 1
CHALSIZE = 2**128


def python_sloth_root(x, diff, p):
    exponent = (p + 1) // 4
    for i in range(diff):
        x = pow(x, exponent, p) ^ 1
    return x


def python_sloth_square(y, diff, p):
    for i in range(diff):
        y = pow(y ^ 1, 2, p)
    return y


def gmpy_sloth_root(x, diff, p):
    exponent = (p + 1) // 4
    x = gmpy2.mpz(x)
    for i in range(diff):
        x = gmpy2.powmod(x, exponent, p).bit_flip(0)
    return int(x)


def gmpy_sloth_square(y, diff, p):
    y = gmpy2.mpz(y)
    p = gmpy2.mpz(p)
    for i in range(diff):
        y = gmpy2.powmod(y.bit_flip(0), 2, p)
    return int(y)


def sloth_root(x, diff, p):
    if HAVE_GMP:
        return gmpy_sloth_root(x, diff, p)
    else:
        return python_sloth_root(x, diff, p)


def sloth_square(x, diff, p):
    if HAVE_GMP:
        return gmpy_sloth_square(x, diff, p)
    else:
        return python_sloth_square(x, diff, p)


def encode_number(num):
    """Encode a number to base64 with minimal padding."""
    size = (num.bit_length() // 24) * 3 + 3
    return str(base64.b64encode(num.to_bytes(size, 'big')), 'utf-8')


def decode_number(enc):
    """Decode a base64 number."""
    return int.from_bytes(base64.b64decode(bytes(enc, 'utf-8')), 'big')


def decode_challenge(enc):
    """Decode a challenge string."""
    dec = enc.split('.')
    if dec[0] != VERSION:
        raise Exception('Unknown challenge version')
    return list(map(decode_number, dec[1:]))


def encode_challenge(arr):
    """Encode values into challenge/solution format."""
    return '.'.join([VERSION] + list(map(encode_number, arr)))


def solve_challenge(chal):
    """Solve a PoW challenge and return the solution."""
    [diff, x] = decode_challenge(chal)
    print(f"Solving PoW: difficulty={diff}, this may take ~30 seconds...")

    y = sloth_root(x, diff, MODULUS)
    solution = encode_challenge([y])

    print("PoW solved!")
    return solution


def verify_challenge(chal, sol):
    """Verify a PoW solution (for testing)."""
    try:
        [diff, x] = decode_challenge(chal)
        [y] = decode_challenge(sol)
        res = sloth_square(y, diff, MODULUS)
        return (x == res) or (MODULUS - x == res)
    except Exception as e:
        print(f"Verification error: {e}")
        return False


if __name__ == "__main__":
    if len(sys.argv) > 1:
        challenge = sys.argv[1]
        solution = solve_challenge(challenge)
        print(f"Solution: {solution}")

        if verify_challenge(challenge, solution):
            print("Verification: PASSED")
        else:
            print("Verification: FAILED")
