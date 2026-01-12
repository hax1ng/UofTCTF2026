#!/usr/bin/env python3
"""
MAT347 Solver - Exploits buggy ECDSA
Hint: "Groups, Rings, and Fields. But only groups (and modules!)"
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from pwn import *
import sys

# P-256 curve parameters
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
a = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
b = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def modinv(a, m):
    return pow(a, -1, m)

# EC point operations
def point_add(P, Q, p, a):
    if P is None:
        return Q
    if Q is None:
        return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0:
            return None
        lam = (3 * x1 * x1 + a) * modinv(2 * y1, p) % p
    else:
        lam = (y2 - y1) * modinv(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def point_mul(k, P, p, a):
    R = None
    while k > 0:
        if k & 1:
            R = point_add(R, P, p, a)
        P = point_add(P, P, p, a)
        k >>= 1
    return R

G = (Gx, Gy)
z = h("a")
c = 1 + h("a")

def collect_data(io):
    """Collect public key, signatures, and ciphertext from server"""
    # Get public key
    line = io.recvline().decode().strip()
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Public key: Q = ({Qx}, {Qy})")

    signatures = []

    # Strategy: collect signatures first, then exchange
    for i in range(50):
        io.recvuntil(b"Sign or Exchange? ")
        io.sendline(b"sign")
        io.recvuntil(b"Message: ")
        io.sendline(b"a")
        sig_line = io.recvline().decode().strip()
        r, s = map(int, sig_line.split())
        signatures.append((r, s))
        if i % 10 == 0:
            print(f"[*] Collected {i+1} signatures...")

    print(f"[*] Collected {len(signatures)} signatures")

    # Get exchange
    io.recvuntil(b"Sign or Exchange? ")
    io.sendline(b"exchange")
    ct_hex = io.recvline().decode().strip()
    ct = bytes.fromhex(ct_hex)
    print(f"[*] Ciphertext: {ct_hex[:40]}...")

    return Q, signatures, ct

def compute_P_points(Q, signatures):
    """
    Compute P_i = s_i*G - r_i*Q for each signature
    For buggy ECDSA: P_i = (z/k_i)*G
    """
    P_list = []
    for r, s in signatures:
        sG = point_mul(s, G, p, a)
        rQ = point_mul(r, Q, p, a)
        # P = sG - rQ = sG + (-rQ)
        neg_rQ = (rQ[0], (-rQ[1]) % p) if rQ else None
        P = point_add(sG, neg_rQ, p, a)
        P_list.append(P)
    return P_list

def try_recover_x_from_known_k(Q, signatures, k_candidate):
    """
    If we know k for signature i, recover x
    From buggy formula: s = z/k + x*r
    So: x = (s - z/k) / r = (s*k - z) / (r*k)
    """
    r, s = signatures[0]
    k = k_candidate

    # x = (s*k - z) * inverse(r*k) mod n
    x_candidate = ((s * k - z) * modinv(r * k, n)) % n

    # Verify: does x_candidate * G = Q?
    Q_check = point_mul(x_candidate, G, p, a)
    if Q_check == Q:
        return x_candidate
    return None

def decrypt_flag(Q, x, ct, k_exchange):
    """Decrypt flag using x and k_exchange"""
    kQ = point_mul(k_exchange, Q, p, a)
    if kQ is None:
        return None

    kQ_x = kQ[0]
    key = long_to_bytes(kQ_x % (2**128), 16)
    iv = long_to_bytes(kQ_x >> 128, 16)

    cipher = AES.new(key, AES.MODE_CBC, iv)
    try:
        flag = unpad(cipher.decrypt(ct), 16)
        return flag
    except:
        return None

def brute_force_counter(Q, signatures, ct, start=0, end=10**7):
    """
    Brute force search for counter value
    """
    print(f"[*] Brute forcing counter from {start} to {end}...")

    r0, s0 = signatures[0]

    for cnt in range(start, end):
        if cnt % 1000000 == 0 and cnt > 0:
            print(f"[*] Checked {cnt}...")

        # k0 = SHA256(str(cnt))
        k0 = h(str(cnt))

        # Check if k0*G has x-coordinate r0
        k0G = point_mul(k0, G, p, a)
        if k0G is None:
            continue

        if k0G[0] == r0:
            print(f"[+] FOUND! Counter = {cnt}")

            # Recover x
            x = ((s0 * k0 - z) * modinv(r0 * k0, n)) % n

            # Compute k_exchange (it's after 50 signatures)
            # Counter after 50 sigs: cnt + 50*c
            cnt_exchange = (cnt + 50 * c) % (2**256)
            k_exchange = h(str(cnt_exchange))

            # Decrypt
            flag = decrypt_flag(Q, x, ct, k_exchange)
            if flag:
                print(f"[+] FLAG: {flag.decode()}")
            return x, k0, cnt

    print(f"[-] Not found in range")
    return None, None, None

def algebraic_attack(Q, signatures):
    """
    Try algebraic attack based on buggy formula structure

    For buggy ECDSA:
    s_i = z/k_i + x*r_i (mod n)

    Key insight: s_i - x*r_i = z/k_i

    For three signatures:
    (s_0 - x*r_0) * (s_1 - x*r_1) * (s_2 - x*r_2) = z^3 / (k_0*k_1*k_2)

    Cross-ratios might reveal x...
    """
    print("[*] Trying algebraic attack...")

    # Compute cross products (x-independent quantities)
    # A_{ij} = s_i*r_j - s_j*r_i = y_i*r_j - y_j*r_i where y_i = s_i - x*r_i

    A = []
    for i in range(len(signatures)):
        row = []
        for j in range(len(signatures)):
            r_i, s_i = signatures[i]
            r_j, s_j = signatures[j]
            a_ij = (s_i * r_j - s_j * r_i) % n
            row.append(a_ij)
        A.append(row)

    print(f"[*] Cross-product matrix computed (sample): A[0][1] = {A[0][1]}")

    # The cross-products satisfy:
    # A_{ij} = y_i*r_j - y_j*r_i = (z/k_i)*r_j - (z/k_j)*r_i = z*(r_j/k_i - r_i/k_j)

    # This is independent of x! But we still need to find k values.

    return None

def exchange_first_attack(io):
    """
    Try exchange-first strategy to see if counter relationship helps
    """
    # Get public key
    line = io.recvline().decode().strip()
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Public key: Q = ({Qx}, {Qy})")

    # Do exchange FIRST
    io.recvuntil(b"Sign or Exchange? ")
    io.sendline(b"exchange")
    ct_hex = io.recvline().decode().strip()
    ct = bytes.fromhex(ct_hex)
    print(f"[*] Ciphertext (exchange first): {ct_hex[:40]}...")

    # Now collect signatures
    signatures = []
    for i in range(50):
        io.recvuntil(b"Sign or Exchange? ")
        io.sendline(b"sign")
        io.recvuntil(b"Message: ")
        io.sendline(b"a")
        sig_line = io.recvline().decode().strip()
        r, s = map(int, sig_line.split())
        signatures.append((r, s))

    print(f"[*] Collected {len(signatures)} signatures (after exchange)")

    # Key insight:
    # k_exchange = SHA256(str(cnt_0))
    # k_0 = SHA256(str(cnt_0 + 1))  # counter +1 after exchange (m=None)
    # k_1 = SHA256(str(cnt_0 + 1 + c))
    # etc.

    # The exchange k and first sign k use consecutive counter values!
    # cnt_exchange = cnt_0
    # cnt_sign_0 = cnt_0 + 1

    return Q, signatures, ct

def main():
    if len(sys.argv) > 1 and sys.argv[1] == "local":
        # Test with local data
        import data
        Qx = data.Qx
        Qy = data.Qy
        ct_hex = data.ct_hex
        sigs = data.signatures
        Q = (Qx, Qy)
        ct = bytes.fromhex(ct_hex)

        print("[*] Using local data")
        print(f"[*] Q = ({Qx}, {Qy})")
        print(f"[*] z = {z}")
        print(f"[*] c = {c}")
        print(f"[*] {len(sigs)} signatures")

        # Try algebraic attack
        algebraic_attack(Q, sigs)

        # Try brute force (limited range)
        brute_force_counter(Q, sigs, ct, 0, 10**6)

    else:
        # Connect to server
        io = remote("104.196.21.25", 5000)

        # Try exchange-first strategy
        Q, signatures, ct = exchange_first_attack(io)

        # Try attacks
        algebraic_attack(Q, signatures)
        brute_force_counter(Q, signatures, ct, 0, 10**6)

        io.close()

if __name__ == "__main__":
    main()
