#!/usr/bin/env python3
"""
Explore RNG behavior - what happens with multiple exchanges?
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

# P-256 parameters
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
a_curve = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def modinv(a, m):
    return pow(a, -1, m)

G = (Gx, Gy)

def point_add(P, Q):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0: return None
        lam = (3 * x1 * x1 + a_curve) * modinv(2 * y1, p) % p
    else:
        lam = (y2 - y1) * modinv(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def point_mul(k, P):
    R = None
    while k > 0:
        if k & 1: R = point_add(R, P)
        P = point_add(P, P)
        k >>= 1
    return R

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

def compute_x(t, r0, s0, r1, s1, z):
    """Compute x for ratio t = k_1/k_0 with message hash z"""
    num = (z - t * z) % n  # z(1 - t) -- WAIT this is wrong
    # Actually: s_0 - t*s_1 = x*(r_0 - t*r_1)
    # But we need to be careful about the buggy formula
    # s = z/k + x*r, so k*(s - x*r) = z
    # For two sigs with same z: k_0*(s_0 - x*r_0) = k_1*(s_1 - x*r_1) = z
    # If t = k_1/k_0, then (s_0 - x*r_0) = t*(s_1 - x*r_1)
    # s_0 - x*r_0 = t*s_1 - t*x*r_1
    # s_0 - t*s_1 = x*r_0 - t*x*r_1 = x*(r_0 - t*r_1)
    # x = (s_0 - t*s_1) / (r_0 - t*r_1)
    num = (s0 - t * s1) % n
    den = (r0 - t * r1) % n
    if den == 0:
        return None
    return (num * modinv(den, n)) % n

def verify_x(x, Q):
    xG = point_mul(x, G)
    return xG == Q

def main():
    """Try signing with alternating messages to see if it helps"""
    io = remote("104.196.21.25", 5000)

    line = handle_pow(io)
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Q = ({Qx}, {Qy})")

    z_a = h("a")
    z_b = h("b")
    print(f"[*] z_a = {z_a}")
    print(f"[*] z_b = {z_b}")

    # Get 4 signatures with same message
    print("[*] Getting signatures...")
    sigs_a = []
    for i in range(4):
        r, s = sign(io, "a")
        sigs_a.append((r, s))
        print(f"[*] Sig a_{i}: r={r}, s={s}")

    ct = exchange(io)
    print(f"[*] Ciphertext: {ct.hex()[:40]}...")
    io.close()

    # The k values are:
    # k_0 = h(str(cnt_0))
    # k_1 = h(str(cnt_0 + 1 + h("a")))
    # k_2 = h(str(cnt_0 + 2 + 2*h("a")))
    # k_3 = h(str(cnt_0 + 3 + 3*h("a")))

    # These are hashes of an arithmetic progression (in counter values)
    # cnt_i = cnt_0 + i*(1 + h("a"))

    # Let c = 1 + h("a"). Then:
    # k_i = h(str(cnt_0 + i*c))

    # The ratio k_1/k_0 = h(str(cnt_0 + c)) / h(str(cnt_0))
    # This is essentially random unless there's something special.

    # Let me try the ratio attack between consecutive pairs
    print("\n[*] Trying ratio attack on different pairs...")

    for i in range(len(sigs_a) - 1):
        r0, s0 = sigs_a[i]
        r1, s1 = sigs_a[i+1]

        print(f"\n[*] Trying sigs {i} and {i+1}...")
        found = False

        # Small positive
        for t in range(1, 500):
            x_cand = compute_x(t, r0, s0, r1, s1, z_a)
            if x_cand and verify_x(x_cand, Q):
                print(f"[+] FOUND with t = {t}!")
                print(f"[+] x = {x_cand}")
                found = True
                break

        if not found:
            # Small negative
            for t in range(1, 500):
                x_cand = compute_x(n - t, r0, s0, r1, s1, z_a)
                if x_cand and verify_x(x_cand, Q):
                    print(f"[+] FOUND with t = n-{t}!")
                    print(f"[+] x = {x_cand}")
                    found = True
                    break

        if not found:
            # Small fractions
            for a in range(1, 50):
                for b in range(1, 50):
                    if a == b:
                        continue
                    t = (a * modinv(b, n)) % n
                    x_cand = compute_x(t, r0, s0, r1, s1, z_a)
                    if x_cand and verify_x(x_cand, Q):
                        print(f"[+] FOUND with t = {a}/{b}!")
                        print(f"[+] x = {x_cand}")
                        found = True
                        break
                if found:
                    break

        if not found:
            print(f"[-] No simple ratio found for sigs {i} and {i+1}")

if __name__ == "__main__":
    main()
