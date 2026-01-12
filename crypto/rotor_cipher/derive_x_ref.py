#!/usr/bin/env python3
"""
Derive RX and Ref using assumed RY and RZ from group consistency.

Key insight: For sample encryption with known RY, RZ:
T = Z @ Y @ X
(T[a], T[b]) must be a Ref swap pair for each (a,b) sample pair.

If RY and RZ are correct, we can search for RX such that all derived
(T[a], T[b]) pairs form a valid 13-pair involution (the Ref).
"""

import random
import time
from itertools import permutations

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

# Build plugboard
pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

pb_inv = inverse(pb)

# Precompute sample pairs
sample_pairs = [(pb[idx(sample_pt[i])], pb_inv[idx(sample_ct[i])])
                for i in range(len(sample_pt))]

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

# Assumed correct rotors from group consistency (0 errors)
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

def get_sample_positions(x_notch, y_notch):
    """Get rotor positions for each sample character."""
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    positions = []
    for i in range(len(sample_pt)):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))

    return positions

def compute_ref_pairs(RX, x_notch, y_notch):
    """
    Compute the Ref pairs derived from sample using given RX.

    Returns: (valid, pairs, errors)
    - valid: True if all pairs are consistent with a 13-pair involution
    - pairs: set of (min, max) tuples representing Ref pairs
    - errors: list of error descriptions
    """
    positions = get_sample_positions(x_notch, y_notch)

    ref_pairs = {}  # Maps each letter to its Ref partner
    errors = []

    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        a, b = sample_pairs[i]

        # Compute T = Z @ Y @ X for this position
        X_perm = rotor_perm(RX, x_pos)
        Y_perm = rotor_perm(RY, y_pos)
        Z_perm = rotor_perm(RZ, z_pos)

        # T[a] and T[b] must be Ref pair
        t_a = Z_perm[Y_perm[X_perm[a]]]
        t_b = Z_perm[Y_perm[X_perm[b]]]

        # Fixed point check
        if t_a == t_b:
            errors.append(f"char {i}: T[{a}]={t_a} = T[{b}]={t_b} (fixed point)")
            continue

        # Consistency check
        if t_a in ref_pairs:
            if ref_pairs[t_a] != t_b:
                errors.append(f"char {i}: conflict {t_a}->{t_b} vs {t_a}->{ref_pairs[t_a]}")
        else:
            ref_pairs[t_a] = t_b

        if t_b in ref_pairs:
            if ref_pairs[t_b] != t_a:
                errors.append(f"char {i}: conflict {t_b}->{t_a} vs {t_b}->{ref_pairs[t_b]}")
        else:
            ref_pairs[t_b] = t_a

    # Check involution property
    for k, v in ref_pairs.items():
        if v in ref_pairs and ref_pairs[v] != k:
            errors.append(f"involution violated: {k}->{v} but {v}->{ref_pairs[v]}")

    # Extract unique pairs
    pairs = set()
    for k, v in ref_pairs.items():
        pairs.add((min(k, v), max(k, v)))

    valid = len(errors) == 0
    return valid, pairs, errors

def score_rx(RX, x_notch, y_notch):
    """Score RX: lower is better (0 = valid Ref derivation)."""
    valid, pairs, errors = compute_ref_pairs(RX, x_notch, y_notch)
    return len(errors)

def build_ref_from_pairs(pairs):
    """Build complete Ref from pairs, filling in uncovered letters."""
    ref = list(range(N))
    covered = set()

    for a, b in pairs:
        ref[a] = b
        ref[b] = a
        covered.add(a)
        covered.add(b)

    # Pair remaining uncovered letters
    uncovered = [i for i in range(N) if i not in covered]
    random.shuffle(uncovered)
    for i in range(0, len(uncovered), 2):
        if i + 1 < len(uncovered):
            ref[uncovered[i]] = uncovered[i + 1]
            ref[uncovered[i + 1]] = uncovered[i]

    return ref

def verify_sample(RX, RY, RZ, Ref, x_notch, y_notch):
    """Verify against sample, returns number of matches."""
    positions = get_sample_positions(x_notch, y_notch)
    matches = 0

    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(sample_pt[i])]

        X_fwd = rotor_perm(RX, x_pos)
        Y_fwd = rotor_perm(RY, y_pos)
        Z_fwd = rotor_perm(RZ, z_pos)

        c = Z_fwd[Y_fwd[X_fwd[c]]]
        c = Ref[c]

        X_inv = inverse(X_fwd)
        Y_inv = inverse(Y_fwd)
        Z_inv = inverse(Z_fwd)
        c = X_inv[Y_inv[Z_inv[c]]]
        c = pb[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

print("=== Derive RX and Ref from Sample ===")
print(f"Using RY = {RY_str}")
print(f"Using RZ = {RZ_str}")
print()

best_overall = (0, None, None, None, None, None)

# Search over X notch and Y notch combinations
for x_notch in range(N):
    for y_notch in range(N):
        best_score = float('inf')
        best_RX = None

        # Hill-climbing search for RX
        for trial in range(200):
            RX = list(range(N))
            random.shuffle(RX)

            score = score_rx(RX, x_notch, y_notch)

            for _ in range(100):
                i, j = random.sample(range(N), 2)
                RX[i], RX[j] = RX[j], RX[i]
                new_score = score_rx(RX, x_notch, y_notch)
                if new_score <= score:
                    score = new_score
                else:
                    RX[i], RX[j] = RX[j], RX[i]

                if score == 0:
                    break

            if score < best_score:
                best_score = score
                best_RX = RX[:]

            if score == 0:
                break

        if best_score == 0 and best_RX:
            # Found valid RX! Derive Ref and verify
            valid, pairs, _ = compute_ref_pairs(best_RX, x_notch, y_notch)
            Ref = build_ref_from_pairs(pairs)
            matches = verify_sample(best_RX, RY, RZ, Ref, x_notch, y_notch)

            if matches > best_overall[0]:
                best_overall = (matches, best_RX[:], Ref[:], x_notch, y_notch, pairs)

            if matches >= 30:  # Promising
                print(f"X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}: {matches}/35 matches!")
                print(f"  RX = {''.join(chr_idx(r) for r in best_RX)}")
                print(f"  Ref pairs: {len(pairs)}")

            if matches == 35:
                print("\n*** SOLUTION FOUND! ***")
                break

        elif best_score <= 5:
            print(f"X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}: best_score {best_score}")

    # Progress
    if x_notch % 5 == 4:
        print(f"  ... checked X notch A-{chr_idx(x_notch)}, best so far: {best_overall[0]}/35")

    if best_overall[0] == 35:
        break

print(f"\nBest overall: {best_overall[0]}/35 matches")
if best_overall[1]:
    matches, RX, Ref, x_n, y_n, pairs = best_overall
    print(f"RX = {''.join(chr_idx(r) for r in RX)}")
    print(f"RY = {RY_str}")
    print(f"RZ = {RZ_str}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")

    # Format Ref pairs
    ref_pairs_str = []
    for a, b in sorted(pairs):
        ref_pairs_str.append(f"{chr_idx(a)}{chr_idx(b)}")
    print(f"Ref pairs ({len(pairs)}): {' '.join(ref_pairs_str)}")

    # Generate flag format
    if len(pairs) == 13:
        ref_str = ''.join(ref_pairs_str)
        print(f"\nFlag format: uoftctf{{{''.join(chr_idx(r) for r in RX)}_{''.join(chr_idx(r) for r in RY)}_{''.join(chr_idx(r) for r in RZ)}_{ref_str}}}")
