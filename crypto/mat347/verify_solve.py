#!/usr/bin/env python3
"""
Verify solve - find which ratio works and properly decrypt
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
z_a = h("a")
c_a = 1 + h("a")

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

def compute_x(t, r0, s0, r1, s1):
    """Compute x for ratio t = k_1/k_0"""
    num = (s0 - t * s1) % n
    den = (r0 - t * r1) % n
    if den == 0:
        return None
    return (num * modinv(den, n)) % n

def verify_x(x, Q):
    """Verify x*G = Q"""
    xG = point_mul(x, G)
    return xG == Q

def try_decrypt(x, k_exchange, Q, ct):
    """Try to decrypt with given k_exchange"""
    kQ = point_mul(k_exchange, Q)
    # Key derivation from chall.py
    key = long_to_bytes(kQ[0] % (2**128), 16)
    iv = long_to_bytes(kQ[0] >> 128, 16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    try:
        flag = unpad(cipher.decrypt(ct), 16)
        return flag
    except:
        return None

def main():
    io = remote("104.196.21.25", 5000)

    # Handle PoW
    line = handle_pow(io)
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Q = ({Qx}, {Qy})")

    # Get just 2 signatures and exchange
    print("[*] Getting 2 signatures then exchange...")
    sigs = []
    for i in range(2):
        r, s = sign(io, "a")
        sigs.append((r, s))
        print(f"[*] Sig {i}: r={r}, s={s}")

    r0, s0 = sigs[0]
    r1, s1 = sigs[1]

    ct = exchange(io)
    print(f"[*] Ciphertext: {ct.hex()[:40]}...")
    io.close()

    # Find x by trying small ratios
    print("\n[*] Searching for x with small ratios...")
    x = None
    found_t = None

    # Small positive integers
    for t in range(1, 1000):
        x_cand = compute_x(t, r0, s0, r1, s1)
        if x_cand and verify_x(x_cand, Q):
            print(f"[+] FOUND! t = {t}")
            x = x_cand
            found_t = t
            break

    # Small negative
    if x is None:
        for t in range(1, 1000):
            x_cand = compute_x(n - t, r0, s0, r1, s1)
            if x_cand and verify_x(x_cand, Q):
                print(f"[+] FOUND! t = n-{t}")
                x = x_cand
                found_t = f"n-{t}"
                break

    # Small fractions
    if x is None:
        for a in range(1, 100):
            for b in range(1, 100):
                if a == b:
                    continue
                t = (a * modinv(b, n)) % n
                x_cand = compute_x(t, r0, s0, r1, s1)
                if x_cand and verify_x(x_cand, Q):
                    print(f"[+] FOUND! t = {a}/{b}")
                    x = x_cand
                    found_t = f"{a}/{b}"
                    break
            else:
                continue
            break

    if x is None:
        print("[-] Could not find x")
        return

    print(f"\n[+] Private key x = {x}")
    print(f"[+] Ratio t = {found_t}")

    # Compute k values
    k0 = (z_a * modinv((s0 - x * r0) % n, n)) % n
    k1 = (z_a * modinv((s1 - x * r1) % n, n)) % n
    print(f"[*] k_0 = {k0}")
    print(f"[*] k_1 = {k1}")

    # k_exchange = h(str(cnt_0 + 2*c))
    # We collected 2 sigs, so exchange uses cnt_0 + 2*c
    # k_0 = h(str(cnt_0))
    # k_1 = h(str(cnt_0 + c))

    # Alternative: we know x, so we can compute x*kG for any k
    # The r values are x-coordinates of k*G!
    # r_0 = (k_0 * G).x
    # r_1 = (k_1 * G).x

    # For exchange, we need k_exchange * G, but we don't get r_exchange

    # However, since we have x and the ciphertext is encrypted with k_exchange * Q...
    # shared_secret = k_exchange * Q = k_exchange * x * G

    # We need to find k_exchange. The counter after 2 signatures is cnt_0 + 2*c
    # k_exchange = h(str(cnt_0 + 2*c))

    # Let's try: can we derive k_exchange from k_0 and k_1?
    # k_0 = h(str(cnt_0))
    # k_1 = h(str(cnt_0 + c))
    # k_exchange = h(str(cnt_0 + 2*c))

    # No direct mathematical relationship due to SHA256...

    # Wait! What if we try exchange FIRST before any signatures?
    # Then k_exchange = h(str(cnt_0)) = k_0 if we then sign!

    print("\n[*] Let's try a different approach: exchange first!")

def main2():
    """Exchange first, then sign to get x"""
    io = remote("104.196.21.25", 5000)

    # Handle PoW
    line = handle_pow(io)
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Q = ({Qx}, {Qy})")

    # Exchange FIRST
    print("[*] Getting exchange first...")
    ct = exchange(io)
    print(f"[*] Ciphertext: {ct.hex()[:40]}...")

    # Now sign twice
    print("[*] Now getting 2 signatures...")
    sigs = []
    for i in range(2):
        r, s = sign(io, "a")
        sigs.append((r, s))
        print(f"[*] Sig {i}: r={r}, s={s}")

    io.close()

    r0, s0 = sigs[0]
    r1, s1 = sigs[1]

    # Find x
    print("\n[*] Searching for x...")
    x = None

    for t in range(1, 1000):
        x_cand = compute_x(t, r0, s0, r1, s1)
        if x_cand and verify_x(x_cand, Q):
            print(f"[+] Found t = {t}")
            x = x_cand
            break

    if x is None:
        for t in range(1, 1000):
            x_cand = compute_x(n - t, r0, s0, r1, s1)
            if x_cand and verify_x(x_cand, Q):
                print(f"[+] Found t = n-{t}")
                x = x_cand
                break

    if x is None:
        for a in range(1, 100):
            for b in range(1, 100):
                if a == b:
                    continue
                t = (a * modinv(b, n)) % n
                x_cand = compute_x(t, r0, s0, r1, s1)
                if x_cand and verify_x(x_cand, Q):
                    print(f"[+] Found t = {a}/{b}")
                    x = x_cand
                    break
            else:
                continue
            break

    if x is None:
        print("[-] Could not find x")
        return

    print(f"\n[+] Private key x = {x}")

    # Now: exchange happened at cnt_0
    # k_exchange = h(str(cnt_0))
    # Then cnt became cnt_0 + c (after exchange call)
    # sig_0 used k_0 = h(str(cnt_0 + c)), cnt became cnt_0 + 2c
    # sig_1 used k_1 = h(str(cnt_0 + 2c)), cnt became cnt_0 + 3c

    # Compute k values from signatures
    k0 = (z_a * modinv((s0 - x * r0) % n, n)) % n
    k1 = (z_a * modinv((s1 - x * r1) % n, n)) % n
    print(f"[*] k_0 = {k0}")
    print(f"[*] k_1 = {k1}")

    # k_0 = h(str(cnt_0 + c))
    # k_1 = h(str(cnt_0 + 2*c))
    # k_exchange = h(str(cnt_0))

    # Still can't compute k_exchange from k_0...

    # BUT WAIT! What if we look at r values?
    # r_0 = (k_0 * G).x
    # We have k_0, so we can verify: point_mul(k_0, G).x should equal r_0
    k0G = point_mul(k0, G)
    print(f"[*] Verification: k_0*G = ({k0G[0]}, {k0G[1]})")
    print(f"[*] r_0 = {r0}")
    print(f"[*] Match: {k0G[0] == r0}")

    # The key insight: we need k_exchange to decrypt
    # k_exchange * Q = k_exchange * x * G
    # If only we knew k_exchange...

    # Actually, r_exchange would be (k_exchange * G).x
    # We don't have r_exchange because exchange doesn't produce a signature

    print("\n[-] Still need k_exchange to decrypt...")

if __name__ == "__main__":
    main()  # Try sign-first again
