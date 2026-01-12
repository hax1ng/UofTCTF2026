#!/usr/bin/env sage
"""
Fast cnt_0 search using SageMath for efficient EC operations
"""
from hashlib import sha256

# P-256 parameters
p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
K = GF(p)
a = K(0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc)
b = K(0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b)
E = EllipticCurve(K, (a, b))
G = E(0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296, 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5)
n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
E.set_order(n * 0x1)
mod = 2^256

def h(m):
    return int.from_bytes(sha256(m.encode()).digest(), 'big')

# Stored data
Qx = 14556150458979195656761526925833994366265865602365665177755432758750108385107
Qy = 36135183746148826573479005593994824973954591973663226012068898445035938939141
Q = E(Qx, Qy)

z_a = 91634880152443617534842621287039938041581081254914058002978601050179556493499
c_a = 91634880152443617534842621287039938041581081254914058002978601050179556493500

signatures = [
    (3036285779554033268751161688341580461187115780343962108557523733376416194652, 107268137930876778164791072595951675665698588778004932295415891637294529865090),
    (84174924505195476372882734548874451671209698766492377361987757050893580702934, 61076702169634125109557017591384662641965619748645672280045087747921067085889),
    (53804537978999755401285201404885733675761573917460780269485293062369993628527, 63808822417918029354931573954643847239762707936608416703572560113923196636537),
]

r0, s0 = signatures[0]
r1, s1 = signatures[1]

print(f"[*] Q = ({Qx}, {Qy})")
print(f"[*] r0 = {r0}")

def check_k(k, expected_r):
    """Check if k*G has x-coordinate = expected_r"""
    kG = int(k) * G
    return int(kG.xy()[0]) == expected_r

# Test small cnt_0
print("\n[*] Testing small cnt_0 values...")
for cnt_0 in range(100000):
    if cnt_0 % 10000 == 0:
        print(f"  cnt_0 = {cnt_0}...")

    k0 = h(str(cnt_0))

    # Quick check: does k0*G have x-coordinate r0?
    if check_k(k0, r0):
        print(f"[+] FOUND! cnt_0 = {cnt_0}")
        print(f"[+] k_0 = {k0}")

        # Compute x
        # From buggy ECDSA: s = z/k + x*r
        # So: k*(s - x*r) = z
        # x = (s*k - z)/(r*k) = s/r - z/(r*k)
        # Or from ratio approach
        k1 = h(str((cnt_0 + int(c_a)) % int(mod)))
        print(f"[+] k_1 = {k1}")

        # x = (s*k - z) * inverse_mod(r*k, n)
        x = ((s0 * k0 - z_a) * inverse_mod(r0 * k0, n)) % n
        print(f"[+] x = {x}")

        # Verify x*G = Q
        if x * G == Q:
            print("[+] VERIFIED: x*G = Q")
        else:
            print("[-] Verification failed")

        break
else:
    print("[-] Not found in [0, 100000)")

# Test near 2^256
print("\n[*] Testing near 2^256...")
for delta in range(100000):
    cnt_0 = int(mod) - delta
    if delta % 10000 == 0:
        print(f"  delta = {delta}...")

    k0 = h(str(cnt_0))
    if check_k(k0, r0):
        print(f"[+] FOUND! cnt_0 = 2^256 - {delta}")
        k1 = h(str((cnt_0 + int(c_a)) % int(mod)))
        x = ((s0 * k0 - z_a) * inverse_mod(r0 * k0, n)) % n
        print(f"[+] x = {x}")
        if x * G == Q:
            print("[+] VERIFIED")
        break
else:
    print("[-] Not found near 2^256")

print("\n[*] Done")
