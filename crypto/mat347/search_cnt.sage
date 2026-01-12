#!/usr/bin/env sage
"""
Search for counter value using EC constraint.
After exchange first, then sign:
- k_exchange = h(str(cnt_0))
- k_0 = h(str(cnt_0 + 1))
- k_1 = h(str(cnt_0 + 1 + c))
where c = 1 + h("a")

The EC constraint is: t_0 * P1 = P2
where t_0 = k_0/k_1, P1 = s_0*G - r_0*Q, P2 = s_1*G - r_1*Q

This becomes: k_0 * P1 = k_1 * P2
=> h(str(cnt_0 + 1)) * P1 = h(str(cnt_0 + 1 + c)) * P2
"""

from hashlib import sha256

def bytes_to_long(b):
    return int.from_bytes(b, 'big')

def long_to_bytes(n, length=None):
    if length is None:
        length = (n.bit_length() + 7) // 8
    return n.to_bytes(length, 'big')

exec(open('data_alt.py').read())

# Setup curve (NIST P-256)
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
K = GF(p)
a = K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
b = K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
E = EllipticCurve(K, (a, b))
Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
G = E(Gx, Gy)
Q = E(Qx, Qy)
E.set_order(n * 0x1)

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

# Get first two signatures from signatures1
r0, s0 = signatures1[0]
r1, s1 = signatures1[1]

# Compute P1 and P2
P1 = int(s0) * G - int(r0) * Q
P2 = int(s1) * G - int(r1) * Q

print(f"P1 = {P1}")
print(f"P2 = {P2}")
print(f"P1 order = {P1.order()}")
print(f"P2 order = {P2.order()}")

c = c_a  # = 1 + h("a")

print(f"\nSearching for small cnt values...")
print(f"c = {c}")

# The constraint: h(str(cnt_0 + 1)) * P1 = h(str(cnt_0 + 1 + c)) * P2
# Note: After exchange, first sign uses k = h(str(cnt_0 + 1))

found = False
for cnt_0 in range(10000000):  # Search up to 10M
    if cnt_0 % 1000000 == 0:
        print(f"  Checked {cnt_0}...")

    k0 = h(str(cnt_0 + 1))
    k1 = h(str(cnt_0 + 1 + c))

    # Check if k0 * P1 = k1 * P2
    lhs = k0 * P1
    rhs = k1 * P2

    if lhs == rhs:
        print(f"\n*** FOUND! cnt_0 = {cnt_0} ***")
        found = True

        # Compute k_exchange
        k_exchange = h(str(cnt_0))
        print(f"k_exchange = {k_exchange}")

        # Compute shared secret for decryption
        shared = k_exchange * Q
        print(f"Shared point = {shared}")

        key = sha256(long_to_bytes(int(shared[0]))).digest()[:16]
        iv = sha256(long_to_bytes(int(shared[1]))).digest()[:16]

        print(f"AES key = {key.hex()}")
        print(f"AES iv = {iv.hex()}")

        # Decrypt
        ct = bytes.fromhex(ct1_hex)
        from Crypto.Cipher import AES
        from Crypto.Util.Padding import unpad
        cipher = AES.new(key, AES.MODE_CBC, iv)
        try:
            pt = unpad(cipher.decrypt(ct), 16)
            print(f"Decrypted: {pt}")
        except Exception as e:
            print(f"Decryption error: {e}")

        break

if not found:
    print("\nNo small cnt found in range.")

    # Try negative search (in case cnt started near 0 and wrapped)
    print("\nTrying modular arithmetic approach...")

    # Alternative: verify the constraint structure
    print("\n=== Analyzing constraint structure ===")

    # For small test
    test_cnt = 12345
    k0_test = h(str(test_cnt + 1))
    k1_test = h(str(test_cnt + 1 + c))

    t_test = (k0_test * pow(k1_test, -1, n)) % n

    print(f"Test cnt={test_cnt}: t0 = {t_test}")
    print(f"t0 * P1 - P2 = {t_test * P1 - P2}")
    print("(Should be O for correct cnt)")
