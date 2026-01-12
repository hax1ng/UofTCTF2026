#!/usr/bin/env python3
"""
Targeted solver using candidate RY and RZ from previous analysis.
Find X and Reflector to complete the solution.
"""

import string
import random
import time
import re
from collections import defaultdict
from itertools import permutations

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Candidate rotors from previous analysis (0-error group consistency)
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"

RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

# Known data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']
Z_NOTCH = 2  # Verified: Z notch at C

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

# Build plugboard
pb_perm = list(range(N))
for a, b in sample_pb:
    pb_perm[idx(a)], pb_perm[idx(b)] = idx(b), idx(a)

def get_positions(x_notch, y_notch, length):
    """Get (x, y, z) positions for each character."""
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    positions = []
    for i in range(length):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def encrypt_char(c, RX, RY, RZ, Ref, x_pos, y_pos, z_pos):
    """Encrypt single character given rotor positions."""
    c = pb_perm[c]
    X_fwd = rotor_perm(RX, x_pos)
    Y_fwd = rotor_perm(RY, y_pos)
    Z_fwd = rotor_perm(RZ, z_pos)
    X_inv = inverse(X_fwd)
    Y_inv = inverse(Y_fwd)
    Z_inv = inverse(Z_fwd)

    c = X_fwd[c]
    c = Y_fwd[c]
    c = Z_fwd[c]
    c = Ref[c]
    c = Z_inv[c]
    c = Y_inv[c]
    c = X_inv[c]
    c = pb_perm[c]
    return c

def sample_score(RX, Ref, x_notch, y_notch):
    """Count matching characters in sample."""
    positions = get_positions(x_notch, y_notch, len(sample_pt))
    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        pt_c = idx(sample_pt[i])
        ct_c = idx(sample_ct[i])
        enc_c = encrypt_char(pt_c, RX, RY, RZ, Ref, x_pos, y_pos, z_pos)
        if enc_c == ct_c:
            matches += 1
    return matches

def random_reflector():
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        ref[letters[i]], ref[letters[i+1]] = letters[i+1], letters[i]
    return ref

def mutate_ref(ref):
    new = ref[:]
    pairs = [(i, new[i]) for i in range(N) if i < new[i]]
    if len(pairs) >= 2:
        (a, b), (c, d) = random.sample(pairs, 2)
        new[a], new[c] = c, a
        new[b], new[d] = d, b
    return new

def search(x_notch, y_notch, max_time=60):
    """Search for X and Ref given notch positions."""
    best_score = 0
    best_X = None
    best_Ref = None

    start = time.time()
    trials = 0

    while time.time() - start < max_time:
        trials += 1

        # Random start
        X = list(range(N))
        random.shuffle(X)
        Ref = random_reflector()

        score = sample_score(X, Ref, x_notch, y_notch)

        # Hill climb
        no_improve = 0
        while no_improve < 5000 and time.time() - start < max_time:
            # Try mutating X
            i, j = random.sample(range(N), 2)
            X[i], X[j] = X[j], X[i]
            new_score = sample_score(X, Ref, x_notch, y_notch)
            if new_score >= score:
                score = new_score
                no_improve = 0 if new_score > score else no_improve + 1
            else:
                X[i], X[j] = X[j], X[i]
                no_improve += 1

            # Try mutating Ref
            new_ref = mutate_ref(Ref)
            new_score = sample_score(X, new_ref, x_notch, y_notch)
            if new_score >= score:
                Ref = new_ref
                score = new_score
                no_improve = 0 if new_score > score else no_improve + 1
            else:
                no_improve += 1

            if score == 35:
                return X, Ref, score, trials

        if score > best_score:
            best_score = score
            best_X = X[:]
            best_Ref = Ref[:]
            print(f"    Trial {trials}: {score}/35 matches")

    return best_X, best_Ref, best_score, trials

def format_ref(ref):
    """Format reflector as sorted pairs."""
    pairs = []
    for i in range(N):
        j = ref[i]
        if i < j:
            pairs.append((chr_idx(i), chr_idx(j)))
    return sorted(pairs)

print("=== Targeted XYZ Solver ===")
print(f"Using candidate RY: {RY_str}")
print(f"Using candidate RZ: {RZ_str}")
print()

best_overall = 0
best_config = None

# Try different notch combinations
for x_notch in range(N):
    for y_notch in range(N):
        print(f"Notches X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}:")

        X, Ref, score, trials = search(x_notch, y_notch, max_time=5)

        if score > best_overall:
            best_overall = score
            best_config = (X, Ref, x_notch, y_notch)
            print(f"  ** NEW BEST: {score}/35 **")

            if score >= 30:
                ref_pairs = format_ref(Ref)
                print(f"  X: {''.join(chr_idx(x) for x in X)}")
                print(f"  Ref: {ref_pairs}")

        if best_overall == 35:
            break
    if best_overall == 35:
        break

print("\n=== Final Result ===")
if best_config:
    X, Ref, x_n, y_n = best_config
    ref_pairs = format_ref(Ref)
    print(f"Best score: {best_overall}/35")
    print(f"RX: {''.join(chr_idx(x) for x in X)}")
    print(f"RY: {RY_str}")
    print(f"RZ: {RZ_str}")
    print(f"Ref: {ref_pairs}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")

    if best_overall == 35:
        # Format flag
        rx_str = ''.join(chr_idx(x) for x in X)
        ry_str = RY_str
        rz_str = RZ_str
        ref_str = '_'.join(''.join(p) for p in ref_pairs)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
