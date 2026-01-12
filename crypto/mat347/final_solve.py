#!/usr/bin/env python3
"""
Final solve attempt - try exchange-first strategy and verify x candidates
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

def main():
    io = remote("104.196.21.25", 5000)

    # Handle PoW
    line = handle_pow(io)
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Q = ({Qx}, {Qy})")

    # Strategy: collect just 2 signatures, then do exchange
    print("[*] Collecting 2 signatures...")
    sigs = []
    for i in range(2):
        r, s = sign(io, "a")
        sigs.append((r, s))
        print(f"[*] Sig {i}: r={r}, s={s}")

    r0, s0 = sigs[0]
    r1, s1 = sigs[1]

    # Get exchange
    ct = exchange(io)
    print(f"[*] Ciphertext: {ct.hex()[:40]}...")

    io.close()

    # Now try to find x by testing small ratios
    print("\n[*] Testing small ratios t = k_1/k_0...")

    # Test small positive integers
    for t in range(1, 1000):
        x = compute_x(t, r0, s0, r1, s1)
        if x and verify_x(x, Q):
            print(f"[+] FOUND! t = {t}, x = {x}")
            break
    else:
        print("[-] Not found with small positive t")

        # Test small negative
        for t in range(1, 1000):
            x = compute_x(n - t, r0, s0, r1, s1)
            if x and verify_x(x, Q):
                print(f"[+] FOUND! t = n-{t}, x = {x}")
                break
        else:
            print("[-] Not found with small negative t")

            # Test small fractions
            for a in range(1, 100):
                for b in range(1, 100):
                    if a == b:
                        continue
                    t = (a * modinv(b, n)) % n
                    x = compute_x(t, r0, s0, r1, s1)
                    if x and verify_x(x, Q):
                        print(f"[+] FOUND! t = {a}/{b}, x = {x}")
                        break
                else:
                    continue
                break

    # If we found x, try to decrypt
    if x:
        print(f"\n[+] Private key x = {x}")

        # Compute k values
        k0 = (z_a * modinv((s0 - x * r0) % n, n)) % n
        k1 = (z_a * modinv((s1 - x * r1) % n, n)) % n
        print(f"[*] k_0 = {k0}")
        print(f"[*] k_1 = {k1}")

        # k_exchange = SHA256(str(cnt_0 + 2*c))
        # We need to find cnt_0 from k_0
        # k_0 = SHA256(str(cnt_0))
        # This requires brute forcing...

        # But we can compute k_exchange * Q = x * (k_exchange * G)
        # If we knew k_exchange, we could decrypt

        # Alternative: try to find cnt_0 by checking small values
        print("\n[*] Trying to find cnt_0...")
        for cnt in range(10**6):
            k_test = h(str(cnt))
            if k_test == k0:
                print(f"[+] FOUND cnt_0 = {cnt}")
                # Compute k_exchange
                cnt_exchange = (cnt + 2 * c_a) % (2**256)
                k_exchange = h(str(cnt_exchange))
                print(f"[*] k_exchange = {k_exchange}")

                # Decrypt
                kQ = point_mul(k_exchange, Q)
                key = long_to_bytes(kQ[0] % (2**128), 16)
                iv = long_to_bytes(kQ[0] >> 128, 16)
                cipher = AES.new(key, AES.MODE_CBC, iv)
                try:
                    flag = unpad(cipher.decrypt(ct), 16)
                    print(f"[+] FLAG: {flag.decode()}")
                except:
                    print("[-] Decryption failed")
                break
        else:
            print("[-] cnt_0 not found in small range")

if __name__ == "__main__":
    main()
