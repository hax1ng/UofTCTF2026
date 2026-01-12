#!/usr/bin/env python3
"""
MAT347 - Multi-message attack
Using different messages creates different counter increments.
This might reveal structure we can exploit.
"""
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from pwn import *
import re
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
    if dec[0] != VERSION:
        raise Exception('Unknown challenge version')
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
    """Handle proof-of-work if present"""
    line = io.recvline().decode().strip()
    if "proof-of-work: enabled" in line:
        print("[*] PoW enabled, solving...")
        # Read until we find the challenge (format: s.XXX.YYY)
        challenge = None
        while True:
            line = io.recvline().decode().strip()
            # Look for challenge format s.BASE64.BASE64
            import re
            match = re.search(r's\.[A-Za-z0-9+/=]+\.[A-Za-z0-9+/=]+', line)
            if match:
                challenge = match.group(0)
                break
            if "Solution?" in line:
                break
        if not challenge:
            raise Exception("Could not find PoW challenge")
        print(f"[*] Challenge: {challenge}")
        io.recvuntil(b"Solution? ")
        solution = solve_pow(challenge)
        print(f"[*] Solution: {solution}")
        io.sendline(solution.encode())
        io.recvuntil(b"Correct")
        io.recvline()  # newline after Correct
        return io.recvline().decode().strip()  # Public key
    elif "proof-of-work: disabled" in line:
        return io.recvline().decode().strip()
    else:
        return line  # Already the public key

# P-256 parameters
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

# EC operations
def point_add(P, Q, p, a):
    if P is None: return Q
    if Q is None: return P
    x1, y1 = P
    x2, y2 = Q
    if x1 == x2:
        if (y1 + y2) % p == 0: return None
        lam = (3 * x1 * x1 + a) * modinv(2 * y1, p) % p
    else:
        lam = (y2 - y1) * modinv(x2 - x1, p) % p
    x3 = (lam * lam - x1 - x2) % p
    y3 = (lam * (x1 - x3) - y1) % p
    return (x3, y3)

def point_mul(k, P, p, a):
    R = None
    while k > 0:
        if k & 1: R = point_add(R, P, p, a)
        P = point_add(P, P, p, a)
        k >>= 1
    return R

G = (Gx, Gy)

# Compute c values for different messages
messages = ['a', 'b', 'c', 'd', 'e']
c_values = {m: 1 + h(m) for m in messages}
z_values = {m: h(m) for m in messages}

print("Counter increments for different messages:")
for m in messages:
    print(f"  c_{m} = 1 + SHA256('{m}') = {c_values[m]}")

def sign_msg(io, msg):
    """Sign a message and return (r, s, z, c)"""
    io.recvuntil(b"Sign or Exchange? ")
    io.sendline(b"sign")
    io.recvuntil(b"Message: ")
    io.sendline(msg.encode())
    sig_line = io.recvline().decode().strip()
    r, s = map(int, sig_line.split())
    return r, s, z_values[msg], c_values[msg]

def exchange(io):
    """Do exchange and return ciphertext"""
    io.recvuntil(b"Sign or Exchange? ")
    io.sendline(b"exchange")
    ct_hex = io.recvline().decode().strip()
    return bytes.fromhex(ct_hex)

def main():
    io = remote("104.196.21.25", 5000)

    # Handle PoW and get public key
    line = handle_pow(io)
    Qx, Qy = eval(line)
    Q = (Qx, Qy)
    print(f"[*] Public key: Q = ({Qx}, {Qy})")

    # Strategy: Use different messages to create different counter sequences
    # Counter values: cnt_0, cnt_0+c_a, cnt_0+c_a+c_b, cnt_0+c_a+c_b+c_a, ...

    # If we sign a,b,a,b,a,b,...:
    # cnt_0, cnt_0+c_a, cnt_0+c_a+c_b, cnt_0+2*c_a+c_b, cnt_0+2*c_a+2*c_b, ...

    # The counter values form a LATTICE in Z_{2^256}!
    # Specifically: cnt_0 + i*c_a + j*c_b for various (i,j)

    # Let's collect signatures with alternating messages
    sigs_a = []
    sigs_b = []

    print("[*] Collecting signatures with alternating messages a,b,a,b,...")
    for i in range(50):
        if i % 2 == 0:
            r, s, z, c = sign_msg(io, 'a')
            sigs_a.append((r, s, i))
        else:
            r, s, z, c = sign_msg(io, 'b')
            sigs_b.append((r, s, i))
        if i % 10 == 0:
            print(f"[*] Collected {i+1} signatures...")

    print(f"[*] Got {len(sigs_a)} 'a' sigs, {len(sigs_b)} 'b' sigs")

    # Now get exchange
    ct = exchange(io)
    print(f"[*] Ciphertext: {ct.hex()[:40]}...")

    # Counter sequence:
    # Sign 0 (a): cnt_0, then cnt = cnt_0 + c_a
    # Sign 1 (b): cnt_0 + c_a, then cnt = cnt_0 + c_a + c_b
    # Sign 2 (a): cnt_0 + c_a + c_b, then cnt = cnt_0 + 2*c_a + c_b
    # Sign 3 (b): cnt_0 + 2*c_a + c_b, then cnt = cnt_0 + 2*c_a + 2*c_b
    # ...
    # Sign 2i (a): cnt_0 + i*c_a + i*c_b
    # Sign 2i+1 (b): cnt_0 + (i+1)*c_a + i*c_b

    c_a = c_values['a']
    c_b = c_values['b']
    z_a = z_values['a']
    z_b = z_values['b']

    print(f"\n[*] c_a = {c_a}")
    print(f"[*] c_b = {c_b}")
    print(f"[*] c_a - c_b = {(c_a - c_b) % (2**256)}")
    print(f"[*] gcd(c_a, c_b) in integers: {__import__('math').gcd(c_a, c_b)}")

    # The key insight: for 'a' signatures at positions 0, 2, 4, ...:
    # k_0 = SHA256(str(cnt_0))
    # k_2 = SHA256(str(cnt_0 + c_a + c_b))
    # k_4 = SHA256(str(cnt_0 + 2*(c_a + c_b)))
    # ...
    # k_{2i} = SHA256(str(cnt_0 + i*(c_a + c_b)))

    # So the 'a' signatures use counters in arithmetic progression with step c_a + c_b!

    step_a = (c_a + c_b) % (2**256)
    print(f"[*] Counter step for 'a' signatures: c_a + c_b = {step_a}")

    # Similarly for 'b' signatures at positions 1, 3, 5, ...:
    # k_1 = SHA256(str(cnt_0 + c_a))
    # k_3 = SHA256(str(cnt_0 + c_a + (c_a + c_b))) = SHA256(str(cnt_0 + 2*c_a + c_b))
    # etc.

    # The key observation: the counter difference between consecutive 'a' sigs
    # is c_a + c_b, which might be special

    # Let's check if c_a + c_b has any special property
    total_step = c_a + c_b
    print(f"\n[*] Total step c_a + c_b = {total_step}")
    print(f"[*] In hex: {hex(total_step)}")
    print(f"[*] Bit length: {total_step.bit_length()}")
    print(f"[*] 2^256 / total_step = {(2**256) / total_step:.4f}")

    # Now let's look at the algebraic structure
    # For 'a' signatures: s_i = z_a/k_i + x*r_i
    # For 'b' signatures: s_i = z_b/k_i + x*r_i

    # Cross-products between 'a' and 'b' signatures might reveal something
    print("\n[*] Computing cross-products between 'a' and 'b' sigs...")

    # For sig_a and sig_b with different z values:
    # s_a - x*r_a = z_a/k_a
    # s_b - x*r_b = z_b/k_b
    #
    # (s_a - x*r_a) / (s_b - x*r_b) = (z_a/k_a) / (z_b/k_b) = z_a*k_b / (z_b*k_a)

    # If we knew k_a/k_b, we could solve for x!
    # And k_a/k_b might have structure from the counter relationship.

    # After sign 0 (a): counter = cnt_0 + c_a
    # Sign 1 (b) uses: cnt_0 + c_a
    # So k_0 (a) uses cnt_0, k_1 (b) uses cnt_0 + c_a
    # They differ by c_a in counter space!

    print("\n[*] Key observation:")
    print("  - Sig 0 (a) uses counter cnt_0")
    print("  - Sig 1 (b) uses counter cnt_0 + c_a")
    print("  - Counter difference: c_a")
    print("  - k_0 = SHA256(str(cnt_0))")
    print("  - k_1 = SHA256(str(cnt_0 + c_a))")

    # Let's save the data for further analysis
    with open("multi_msg_data.py", "w") as f:
        f.write(f"Qx = {Qx}\n")
        f.write(f"Qy = {Qy}\n")
        f.write(f"ct_hex = '{ct.hex()}'\n")
        f.write(f"z_a = {z_a}\n")
        f.write(f"z_b = {z_b}\n")
        f.write(f"c_a = {c_a}\n")
        f.write(f"c_b = {c_b}\n")
        f.write(f"sigs_a = {sigs_a}\n")
        f.write(f"sigs_b = {sigs_b}\n")

    print("\n[*] Saved data to multi_msg_data.py")

    io.close()

if __name__ == "__main__":
    main()
