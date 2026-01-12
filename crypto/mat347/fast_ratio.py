#!/usr/bin/env python3
"""
Fast ratio search - compute x candidates and output them for manual verification
"""
import data

n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551

def modinv(a, m):
    return pow(a, -1, m)

signatures = data.signatures
z = data.z

# Use first two signatures
r0, s0 = signatures[0]
r1, s1 = signatures[1]

print(f"z = {z}")
print(f"n = {n}")
print(f"r0, s0 = {r0}, {s0}")
print(f"r1, s1 = {r1}, {s1}")

# For ratio t = k_1/k_0:
# x = (s_0 - t*s_1) / (r_0 - t*r_1) mod n

def compute_x(t):
    """Compute x for given ratio t"""
    num = (s0 - t * s1) % n
    den = (r0 - t * r1) % n
    if den == 0:
        return None
    return (num * modinv(den, n)) % n

# Also, for the correct x, we should have:
# k_0 * (s_0 - x*r_0) = z
# k_0 = z / (s_0 - x*r_0)
# And k_0 should be a SHA256 output (256-bit)

def get_k0(x):
    """Get k_0 for given x"""
    y0 = (s0 - x * r0) % n
    if y0 == 0:
        return None
    return (z * modinv(y0, n)) % n

# Check a bunch of ratios
print("\n[*] Checking small integer ratios...")
candidates = []

for t in range(1, 100):
    x = compute_x(t)
    if x is not None:
        k0 = get_k0(x)
        # Check if k0 looks reasonable (256-bit number)
        if k0 is not None and k0 > 0 and k0.bit_length() >= 250 and k0.bit_length() <= 256:
            candidates.append((t, x, k0, 'int'))

for t in range(1, 100):
    neg_t = (n - t) % n
    x = compute_x(neg_t)
    if x is not None:
        k0 = get_k0(x)
        if k0 is not None and k0 > 0 and k0.bit_length() >= 250 and k0.bit_length() <= 256:
            candidates.append((f"n-{t}", x, k0, 'neg_int'))

# Rational ratios a/b
print("[*] Checking rational ratios a/b...")
for a in range(1, 100):
    for b in range(1, 100):
        if a == b:
            continue
        t = (a * modinv(b, n)) % n
        x = compute_x(t)
        if x is not None:
            k0 = get_k0(x)
            if k0 is not None and k0 > 0 and k0.bit_length() >= 250 and k0.bit_length() <= 256:
                candidates.append((f"{a}/{b}", x, k0, 'rat'))

print(f"\n[*] Found {len(candidates)} candidates with reasonable k0 bit length")

# For each candidate, check consistency with second signature
print("\n[*] Checking consistency across signatures...")
consistent = []
for t, x, k0, typ in candidates:
    # For signature 1: k_1 = z / (s_1 - x*r_1)
    y1 = (s1 - x * r1) % n
    if y1 == 0:
        continue
    k1 = (z * modinv(y1, n)) % n

    # Check if k1 is also 256-bit
    if k1.bit_length() >= 250 and k1.bit_length() <= 256:
        # The ratio k1/k0 should be small if our guess is correct
        ratio = (k1 * modinv(k0, n)) % n
        ratio_inv = modinv(ratio, n)

        # Check if ratio is close to t (it should be!)
        if isinstance(t, int):
            expected_ratio = t
        elif t.startswith('n-'):
            expected_ratio = n - int(t[2:])
        else:
            a, b = map(int, t.split('/'))
            expected_ratio = (a * modinv(b, n)) % n

        if ratio == expected_ratio:
            consistent.append((t, x, k0, k1))
            print(f"[+] Consistent: t={t}, x={str(x)[:50]}...")

print(f"\n[*] Found {len(consistent)} consistent candidates")

if consistent:
    print("\n[*] Best candidate:")
    t, x, k0, k1 = consistent[0]
    print(f"t = {t}")
    print(f"x = {x}")
    print(f"k0 = {k0}")
    print(f"k1 = {k1}")

    # Try to decrypt with this x
    from hashlib import sha256
    from Crypto.Util.number import long_to_bytes
    from Crypto.Cipher import AES
    from Crypto.Util.Padding import unpad

    # k_exchange is k_50 (after 50 signatures)
    # We need to find the counter pattern
    # From k_0 and k_1, compute counter difference
    # k_i = SHA256(str(cnt_0 + i*c))

    # We found k_0 and k_1. Can we find cnt_0?
    # This requires brute forcing SHA256, which is infeasible.

    # But wait! We have x, so we can compute k_exchange*Q = k_exchange*x*G
    # We don't know k_exchange, but maybe we can figure it out...

    print("\n[*] Computing all k values...")
    k_values = []
    for i, (r_i, s_i) in enumerate(signatures):
        y_i = (s_i - x * r_i) % n
        k_i = (z * modinv(y_i, n)) % n
        k_values.append(k_i)
        if i < 5:
            print(f"k_{i} = {k_i}")

    # k_exchange should be related to k_49 by the counter progression
    # But we still need cnt_0 to compute k_exchange
else:
    print("[-] No consistent candidates found")

    # Let's output the first few candidates anyway
    print("\n[*] First 10 candidates (may not be correct):")
    for i, (t, x, k0, typ) in enumerate(candidates[:10]):
        print(f"  t={t}, x={str(x)[:50]}...")
