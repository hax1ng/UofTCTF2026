#!/usr/bin/env python3
"""
Multi-exchange strategy: collect many exchanges and look for patterns
Exchange uses m=None, so counter increments by just 1 each time.
This means consecutive k values are h(str(cnt)), h(str(cnt+1)), ...
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from pwn import *
import base64

# PoW solving
VERSION = 's'
MODULUS = 2**1279-1

try:
    import gmpy2
    HAVE_GMP = True
except ImportError:
    HAVE_GMP = False

def decode_number(enc):
    return int.from_bytes(base64.b64decode(bytes(enc, 'utf-8')), 'big')

def encode_number(num):
    size = (num.bit_length() // 24) * 3 + 3
    return str(base64.b64encode(num.to_bytes(size, 'big')), 'utf-8')

def decode_challenge(enc):
    dec = enc.split('.')
    return list(map(decode_number, dec[1:]))

def encode_challenge(arr):
    return '.'.join([VERSION] + list(map(encode_number, arr)))

def sloth_root(x, diff, p):
    exponent = (p + 1) // 4
    if HAVE_GMP:
        for i in range(diff):
            x = gmpy2.powmod(x, exponent, p).bit_flip(0)
        return int(x)
    else:
        for i in range(diff):
            x = pow(x, exponent, p) ^ 1
        return x

def solve_pow(chal):
    [diff, x] = decode_challenge(chal)
    print(f"[*] Solving PoW with difficulty {diff}...")
    y = sloth_root(x, diff, MODULUS)
    return encode_challenge([y])

def handle_pow(io):
    import re
    line = io.recvline().decode().strip()
    if "proof-of-work: enabled" in line:
        print("[*] PoW enabled, solving...")
        challenge = None
        while True:
            line = io.recvline().decode().strip()
            match = re.search(r's\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+', line)
            if match:
                challenge = match.group(0)
                break
            if "Solution?" in line:
                break
        io.recvuntil(b"Solution? ")
        solution = solve_pow(challenge)
        io.sendline(solution.encode())
        io.recvuntil(b"Correct")
        io.recvline()
        return io.recvline().decode().strip()
    elif "proof-of-work: disabled" in line:
        return io.recvline().decode().strip()
    else:
        return line

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def sign(io, msg):
    io.recvuntil(b"Sign or Exchange? ")
    io.sendline(b"sign")
    io.recvuntil(b"Message: ")
    io.sendline(msg.encode())
    sig_line = io.recvline().decode().strip()
    r, s = map(int, sig_line.split())
    return r, s

def exchange(io):
    io.recvuntil(b"Sign or Exchange? ")
    io.sendline(b"exchange")
    ct_hex = io.recvline().decode().strip()
    return bytes.fromhex(ct_hex)

def main():
    io = remote("104.196.21.25", 5000)

    line = handle_pow(io)
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Q = ({Qx}, {Qy})")

    # Strategy: Do many exchanges to collect ciphertexts
    # Each exchange encrypts the same plaintext with different k*Q
    # Counter increments: cnt_0, cnt_0+1, cnt_0+2, ...
    # k values: h(str(cnt_0)), h(str(cnt_0+1)), ...

    print("[*] Collecting multiple exchange ciphertexts...")
    ciphertexts = []
    for i in range(10):
        ct = exchange(io)
        ciphertexts.append(ct)
        print(f"[*] Exchange {i}: {ct.hex()[:40]}...")

    # Now get some signatures to find x
    print("\n[*] Collecting signatures...")
    sigs = []
    for i in range(10):
        r, s = sign(io, "a")
        sigs.append((r, s))
        print(f"[*] Sig {i}: r={r}, s={s}")

    io.close()

    # After 10 exchanges, counter is at cnt_0 + 10
    # After 10 signatures of "a", counter is at cnt_0 + 10 + 10*c where c = 1 + h("a")

    z_a = h("a")
    c_a = 1 + z_a
    n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551

    print(f"\n[*] z_a = {z_a}")
    print(f"[*] c_a = {c_a}")

    # For signatures:
    # sig_0 uses k = h(str(cnt_0 + 10))
    # sig_1 uses k = h(str(cnt_0 + 10 + c_a))
    # etc.

    # The relationship between exchange k's and signature k's:
    # exchange_0: k = h(str(cnt_0))
    # exchange_9: k = h(str(cnt_0 + 9))
    # sig_0: k = h(str(cnt_0 + 10))

    # So exchange_9 and sig_0 use consecutive counter values!
    # k_ex9 = h(str(cnt_0 + 9))
    # k_sig0 = h(str(cnt_0 + 10))

    # Still no algebraic relationship...

    # Let me try a different approach: look for relationships in r values
    # r_i = (k_i * G).x
    # If k_i and k_j have some simple relationship, r_i and r_j might too

    print("\n[*] Analyzing r values...")
    r_values = [r for r, s in sigs]
    for i in range(len(r_values)):
        for j in range(i+1, len(r_values)):
            # Check if r_i/r_j is simple
            ratio = (r_values[i] * pow(r_values[j], -1, n)) % n
            # Check if ratio is small
            if ratio < 1000 or n - ratio < 1000:
                print(f"[!] r_{i}/r_{j} ≈ {ratio if ratio < 1000 else -(n-ratio)}")

    # Check relationships between s values
    print("\n[*] Analyzing s values...")
    s_values = [s for r, s in sigs]
    for i in range(len(s_values)):
        for j in range(i+1, len(s_values)):
            ratio = (s_values[i] * pow(s_values[j], -1, n)) % n
            if ratio < 1000 or n - ratio < 1000:
                print(f"[!] s_{i}/s_{j} ≈ {ratio if ratio < 1000 else -(n-ratio)}")

    # Check for linear relations: a*s_i + b*s_j mod n is small
    print("\n[*] Checking linear combinations...")
    for a in range(-10, 11):
        for b in range(-10, 11):
            if a == 0 and b == 0:
                continue
            for i in range(len(sigs)):
                for j in range(len(sigs)):
                    if i == j:
                        continue
                    val = (a * s_values[i] + b * s_values[j]) % n
                    if val < 1000 or n - val < 1000:
                        print(f"[!] {a}*s_{i} + {b}*s_{j} ≈ {val if val < 1000 else -(n-val)}")

if __name__ == "__main__":
    main()
