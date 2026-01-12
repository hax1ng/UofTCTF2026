#!/usr/bin/env python3
"""
Verify if the assumed RY and RZ from group consistency make sense.
Test with a brute-force search over small RX space.
"""

import random
from itertools import permutations

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

def random_reflector():
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        ref[letters[i]], ref[letters[i+1]] = letters[i+1], letters[i]
    return ref

def encrypt_char(c_idx, RX, RY, RZ, Ref, x_pos, y_pos, z_pos):
    """Encrypt a single character with XYZ order."""
    c = c_idx
    X_fwd = rotor_perm(RX, x_pos)
    Y_fwd = rotor_perm(RY, y_pos)
    Z_fwd = rotor_perm(RZ, z_pos)
    X_inv = inverse(X_fwd)
    Y_inv = inverse(Y_fwd)
    Z_inv = inverse(Z_fwd)

    # Forward through X, Y, Z
    c = X_fwd[c]
    c = Y_fwd[c]
    c = Z_fwd[c]
    # Through reflector
    c = Ref[c]
    # Backward through Z, Y, X
    c = Z_inv[c]
    c = Y_inv[c]
    c = X_inv[c]
    return c

def test_sample(RX, RY, RZ, Ref, x_notch, y_notch):
    """Test against sample with given notch positions."""
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    matches = 0
    for i in range(len(sample_pt)):
        # Step before encryption
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        # Encrypt
        pt_char = pb[idx(sample_pt[i])]  # Through plugboard
        ct_char = encrypt_char(pt_char, RX, RY, RZ, Ref, x_pos, y_pos, z_pos)
        ct_char = pb[ct_char]  # Through plugboard again

        if ct_char == idx(sample_ct[i]):
            matches += 1

    return matches

print("=== Verify RY/RZ with Random Search ===")
print(f"RY = {RY_str}")
print(f"RZ = {RZ_str}")
print()

# Try random RX and Ref with the assumed RY and RZ
best = (0, None, None, None, None)

for trial in range(100000):
    RX = list(range(N))
    random.shuffle(RX)
    Ref = random_reflector()

    # Try all notch combinations quickly
    for x_notch in range(N):
        for y_notch in range(N):
            m = test_sample(RX, RY, RZ, Ref, x_notch, y_notch)
            if m > best[0]:
                best = (m, RX[:], Ref[:], x_notch, y_notch)
                print(f"Trial {trial}: {m}/35 matches, X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}")
            if m == 35:
                break
        if m == 35:
            break
    if m == 35:
        break

    if trial % 10000 == 9999:
        print(f"  ... {trial+1} trials, best {best[0]}/35")

print(f"\nFinal best: {best[0]}/35")
if best[0] > 0:
    print(f"RX = {''.join(chr_idx(r) for r in best[1])}")
    print(f"Notches: X@{chr_idx(best[3])}, Y@{chr_idx(best[4])}")
