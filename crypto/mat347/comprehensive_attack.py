#!/usr/bin/env python3
"""
Comprehensive attack - collect fresh data and try multiple approaches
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

def point_neg(P):
    if P is None: return None
    return (P[0], (-P[1]) % p)

def point_mul(k, P):
    if k < 0:
        return point_mul(-k, point_neg(P))
    R = None
    while k > 0:
        if k & 1: R = point_add(R, P)
        P = point_add(P, P)
        k >>= 1
    return R

G = (Gx, Gy)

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

    z_a = h("a")
    c_a = 1 + z_a
    z_b = h("b")
    c_b = 1 + z_b

    # Strategy: collect signatures with different messages to create equations
    # with different z values
    print("\n[*] Strategy: Collect signatures with messages 'a' and 'b'")

    # First, let's try: sign("a"), sign("b")
    # k_0 = h(str(cnt_0))
    # k_1 = h(str(cnt_0 + c_a))

    print("[*] Collecting signatures...")
    sig_a0 = sign(io, "a")
    sig_a1 = sign(io, "a")
    sig_b = sign(io, "b")
    sig_a2 = sign(io, "a")

    print(f"  sig_a0: r={sig_a0[0]}, s={sig_a0[1]}")
    print(f"  sig_a1: r={sig_a1[0]}, s={sig_a1[1]}")
    print(f"  sig_b: r={sig_b[0]}, s={sig_b[1]}")
    print(f"  sig_a2: r={sig_a2[0]}, s={sig_a2[1]}")

    ct = exchange(io)
    print(f"\n[*] Ciphertext: {ct.hex()[:40]}...")

    io.close()

    # For buggy ECDSA: k*(s - x*r) = z
    # So: k = z / (s - x*r)

    # From sig_a0 and sig_a1 (same z_a):
    # k_0 / k_1 = (s1 - x*r1) / (s0 - x*r0)

    # From sig_a0 (z_a) and sig_b (z_b):
    # k_0 * (s_a0 - x*r_a0) = z_a
    # k_2 * (s_b - x*r_b) = z_b

    # Let's compute P points: P_i = s_i*G - r_i*Q
    print("\n[*] Computing P points...")

    def compute_P(r, s, Q):
        sG = point_mul(s, G)
        rQ = point_mul(r, Q)
        return point_add(sG, point_neg(rQ))

    P_a0 = compute_P(sig_a0[0], sig_a0[1], Q)
    P_a1 = compute_P(sig_a1[0], sig_a1[1], Q)
    P_b = compute_P(sig_b[0], sig_b[1], Q)
    P_a2 = compute_P(sig_a2[0], sig_a2[1], Q)

    print(f"  P_a0 = ({P_a0[0]}, {P_a0[1]})")
    print(f"  P_a1 = ({P_a1[0]}, {P_a1[1]})")

    # P_a0 = (z_a/k_0)*G
    # P_a1 = (z_a/k_1)*G
    # P_b = (z_b/k_2)*G

    Z_a = point_mul(z_a, G)
    Z_b = point_mul(z_b, G)
    print(f"\n  Z_a = z_a*G = ({Z_a[0]}, {Z_a[1]})")
    print(f"  Z_b = z_b*G = ({Z_b[0]}, {Z_b[1]})")

    # Property: k_i * P_i = Z (where Z is z*G for the message's z)
    # So k_0 * P_a0 = Z_a, k_1 * P_a1 = Z_a, k_2 * P_b = Z_b

    # Search for small linear combination
    print("\n[*] Searching for small linear combinations...")

    # Check: a*P_a0 = b*P_a1 for small a, b
    # This would mean (z_a/k_0)*a = (z_a/k_1)*b => k_1/k_0 = b/a

    found_x = None
    B = 500  # Search range

    # Precompute multiples
    print("[*] Precomputing multiples of P_a0 and P_a1...")
    P0_dict = {}
    P1_dict = {}

    curr0 = None
    curr1 = None
    for i in range(1, B+1):
        curr0 = point_add(curr0, P_a0)
        curr1 = point_add(curr1, P_a1)
        P0_dict[i] = curr0
        P1_dict[i] = curr1

    # Check a*P_a0 = b*P_a1
    print("[*] Checking a*P_a0 = b*P_a1...")
    for a in range(1, B+1):
        for b in range(1, B+1):
            if P0_dict[a] == P1_dict[b]:
                print(f"[+] Found: {a}*P_a0 = {b}*P_a1")
                print(f"    => k_1/k_0 = {a}/{b}")

                t = (a * modinv(b, n)) % n
                r0, s0 = sig_a0
                r1, s1 = sig_a1
                x = ((s0 - t * s1) * modinv(r0 - t * r1, n)) % n
                print(f"    => x = {x}")

                # Verify
                xG = point_mul(x, G)
                if xG == Q:
                    print("[+] VERIFIED: x*G = Q")
                    found_x = x
                break
        if found_x:
            break

    if not found_x:
        print("[-] No simple ratio found between P_a0 and P_a1")

        # Try: a*P_a0 + b*P_a1 = Z_a
        # a*(z_a/k_0) + b*(z_a/k_1) = z_a
        # a/k_0 + b/k_1 = 1
        print("\n[*] Checking a*P_a0 + b*P_a1 = Z_a...")

        for a in range(-B, B+1):
            for b in range(-B, B+1):
                if a == 0 and b == 0:
                    continue

                aP0 = None if a == 0 else (P0_dict[a] if a > 0 else point_neg(P0_dict[-a]))
                bP1 = None if b == 0 else (P1_dict[b] if b > 0 else point_neg(P1_dict[-b]))
                combo = point_add(aP0, bP1)

                if combo == Z_a:
                    print(f"[+] Found: {a}*P_a0 + {b}*P_a1 = Z_a")
                    print(f"    => {a}/k_0 + {b}/k_1 = 1")
                    break
            else:
                continue
            break

    if found_x:
        print(f"\n[+] Found x = {found_x}")
        # Now need to decrypt...
        # k values and cnt_0 still unknown

    print("\n[*] Done")

if __name__ == "__main__":
    main()
