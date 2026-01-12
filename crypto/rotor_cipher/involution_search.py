#!/usr/bin/env python3
"""
Search for X using the involution validity constraint.

Key insight: Inner must be a valid involution with no fixed points.
From sample: Inner[X[a_i]] = X[h_i] forms swap pairs.
Filter X candidates by checking if derived pairs are valid.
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

# Build plugboard
pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
pb_inv = inverse(pb)

# Precompute sample pairs: (a_i, h_i) where a = pb[pt], h = pb_inv[ct]
sample_pairs = [(pb[idx(sample_pt[i])], pb_inv[idx(sample_ct[i])])
                for i in range(len(sample_pt))]

def get_sample_positions(x_notch, y_notch=25):
    """Get (x_pos, y_pos, z_pos) for each sample character."""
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

def check_involution_validity(X, x_notch, y_notch=25):
    """
    Check if X produces a valid Inner from sample.

    Returns:
    - (True, inner_map, groups) if valid
    - (False, error_type, None) if invalid

    inner_map: dict mapping i -> j for swap pairs
    groups: dict mapping (y, z) -> list of Inner constraints for that group
    """
    positions = get_sample_positions(x_notch, y_notch)

    # Group by (y, z) position - each group has its own Inner
    groups = {}
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        key = (y_pos, z_pos)
        if key not in groups:
            groups[key] = {'inner_map': {}, 'chars': []}

        a, h = sample_pairs[i]
        X_p = rotor_perm(X, x_pos)
        x_a = X_p[a]
        x_h = X_p[h]

        groups[key]['chars'].append(i)

        # Check no fixed points
        if x_a == x_h:
            return False, f"fixed_point_char_{i}", None

        # Check consistency
        inner_map = groups[key]['inner_map']
        if x_a in inner_map:
            if inner_map[x_a] != x_h:
                return False, f"inconsistent_char_{i}", None
        else:
            inner_map[x_a] = x_h

        # Also add reverse (involution property)
        if x_h in inner_map:
            if inner_map[x_h] != x_a:
                return False, f"involution_violated_char_{i}", None
        else:
            inner_map[x_h] = x_a

    # Check each group's Inner can extend to valid 13-pair involution
    for key, group in groups.items():
        inner_map = group['inner_map']

        # Count how many pairs we have
        pairs_seen = set()
        for k, v in inner_map.items():
            pair = (min(k, v), max(k, v))
            pairs_seen.add(pair)

        # We need exactly 13 pairs covering all 26 letters
        # The partial inner_map must be extendable
        covered = set(inner_map.keys())
        uncovered = set(range(N)) - covered

        # If all 26 are covered, check we have exactly 13 pairs
        if len(covered) == 26:
            if len(pairs_seen) != 13:
                return False, f"wrong_pair_count_{key}", None

    return True, groups, None

def score_involution(X, x_notch, y_notch=25):
    """
    Score X based on how close it is to producing valid Inner.
    Lower is better. 0 means valid.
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

        # Fixed point is bad
        if x_a == x_h:
            errors += 10
            continue

        # Inconsistency is bad
        if x_a in inner_map:
            if inner_map[x_a] != x_h:
                errors += 1
        else:
            inner_map[x_a] = x_h

        # Involution violation is bad
        if x_h in inner_map:
            if inner_map[x_h] != x_a:
                errors += 1
        else:
            inner_map[x_h] = x_a

    return errors

print("=== Involution-Based X Search ===\n")

# Try each X notch position
for x_notch in range(N):
    print(f"X notch at {chr_idx(x_notch)}:")

    best_score = float('inf')
    best_X = None
    valid_count = 0

    start = time.time()
    for trial in range(5000):
        X = list(range(N))
        random.shuffle(X)

        # Hill climb to minimize score
        score = score_involution(X, x_notch)

        for _ in range(100):
            i, j = random.sample(range(N), 2)
            X[i], X[j] = X[j], X[i]
            new_score = score_involution(X, x_notch)
            if new_score <= score:
                score = new_score
            else:
                X[i], X[j] = X[j], X[i]

            if score == 0:
                break

        if score < best_score:
            best_score = score
            best_X = X[:]

        if score == 0:
            # Check full validity
            valid, result, _ = check_involution_validity(X, x_notch)
            if valid:
                valid_count += 1
                if valid_count <= 3:  # Show first few
                    print(f"  Valid X found: {''.join(chr_idx(x) for x in X)}")

        if time.time() - start > 10:  # 10 sec per notch
            break

    print(f"  Best score: {best_score}, Valid found: {valid_count}")

    if valid_count > 0 and best_X:
        # Show the Inner structure for best valid X
        valid, groups, _ = check_involution_validity(best_X, x_notch)
        if valid:
            print(f"  Inner groups: {len(groups)}")
            for key, group in sorted(groups.items()):
                y, z = key
                inner_map = group['inner_map']
                coverage = len(inner_map)
                print(f"    Y@{chr_idx(y)}, Z@{chr_idx(z)}: {coverage}/26 positions covered, {len(group['chars'])} chars")

print("\n=== Summary ===")
print("Look for X notch positions with valid X candidates.")
print("Those candidates can be verified against log data.")
