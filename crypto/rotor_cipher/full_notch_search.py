#!/usr/bin/env python3
"""
Search for X considering all possible X and Y notch combinations.
"""

import string
import random
import time

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
pb_inv = inverse(pb)

sample_pairs = [(pb[idx(sample_pt[i])], pb_inv[idx(sample_ct[i])])
                for i in range(len(sample_pt))]

def get_sample_positions(x_notch, y_notch, z_notch=idx('C')):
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

def score_inner_consistency(X, x_notch, y_notch):
    """
    Score based on Inner consistency only (not full involution check).
    Each (y, z) group should have consistent Inner.
    Score = number of inconsistencies.
    """
    positions = get_sample_positions(x_notch, y_notch)
    groups = {}
    errors = 0

    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        key = (y_pos, z_pos)
        if key not in groups:
            groups[key] = {}

        a, h = sample_pairs[i]
        X_p = rotor_perm(X, x_pos)
        x_a = X_p[a]
        x_h = X_p[h]

        inner_map = groups[key]

        # Fixed point penalty
        if x_a == x_h:
            errors += 5
            continue

        # Inconsistency check
        if x_a in inner_map:
            if inner_map[x_a] != x_h:
                errors += 1
        else:
            inner_map[x_a] = x_h

    return errors, groups

def check_inner_extendable(groups):
    """
    Check if each group's Inner can extend to valid involution.
    Returns True if all groups are extendable.
    """
    for key, inner_map in groups.items():
        # Check involution property on known pairs
        for k, v in inner_map.items():
            if v in inner_map and inner_map[v] != k:
                return False

        # Check no element maps to itself
        for k, v in inner_map.items():
            if k == v:
                return False

    return True

print("=== Full Notch Search ===\n")

best_overall = (float('inf'), None, None, None)

# Try all (x_notch, y_notch) combinations
for x_notch in range(N):
    for y_notch in range(N):
        best_score = float('inf')
        best_X = None

        for trial in range(500):
            X = list(range(N))
            random.shuffle(X)

            score, groups = score_inner_consistency(X, x_notch, y_notch)

            for _ in range(50):
                i, j = random.sample(range(N), 2)
                X[i], X[j] = X[j], X[i]
                new_score, new_groups = score_inner_consistency(X, x_notch, y_notch)
                if new_score <= score:
                    score = new_score
                    groups = new_groups
                else:
                    X[i], X[j] = X[j], X[i]

                if score == 0:
                    break

            if score < best_score:
                best_score = score
                best_X = X[:]

            if score == 0:
                break

        if best_score == 0 and best_X:
            _, groups = score_inner_consistency(best_X, x_notch, y_notch)
            if check_inner_extendable(groups):
                if best_score < best_overall[0]:
                    best_overall = (best_score, best_X, x_notch, y_notch)
                print(f"X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}: score 0, extendable!")
                print(f"  X = {''.join(chr_idx(x) for x in best_X)}")
                print(f"  Groups: {len(groups)}")

                # Show group coverage
                for (y, z), inner_map in sorted(groups.items()):
                    pairs = set()
                    for k, v in inner_map.items():
                        pairs.add((min(k, v), max(k, v)))
                    print(f"    Y@{chr_idx(y)}, Z@{chr_idx(z)}: {len(pairs)} pairs, {len(inner_map)} mappings")

        elif best_score <= 2:
            print(f"X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}: score {best_score}")

print(f"\nBest overall: score {best_overall[0]}")
if best_overall[1]:
    print(f"X = {''.join(chr_idx(x) for x in best_overall[1])}")
    print(f"Notches: X@{chr_idx(best_overall[2])}, Y@{chr_idx(best_overall[3])}")
