#!/usr/bin/env python3
"""
Sample-constrained solver handling Y stepping.

Key insight: Y always steps at least once during the 35-char sample,
since X cycles through all 26 positions.

Strategy:
1. For each (x_notch, y_notch) pair, determine when Y steps
2. Group sample chars by (y_pos, z_pos) - each group has its own Inner
3. Find X such that all Inner constraints are valid involutions
4. Derive Y, Z, Ref from the Inner constraints
"""

import string
import random
import time
import re
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

sample_pairs = [(pb[idx(pt)], pb[idx(ct)]) for pt, ct in zip(sample_pt, sample_ct)]

def get_positions(x_notch, y_notch):
    x_pos = idx('O')  # 14
    y_pos = idx('J')  # 9
    z_pos = idx('B')  # 1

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

def get_yz_groups(x_notch, y_notch):
    """Group sample indices by (y_pos, z_pos)."""
    positions = get_positions(x_notch, y_notch)
    groups = defaultdict(list)
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        groups[(y_pos, z_pos)].append((i, x_pos))
    return groups

def validate_x_for_notches(X, x_notch, y_notch):
    """
    Check if X produces valid Inner constraints for given notches.
    Returns (valid, error_count, inner_maps) where inner_maps is dict of (y,z) -> inner_map
    """
    positions = get_positions(x_notch, y_notch)
    groups = defaultdict(list)

    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        a, h = sample_pairs[i]
        X_p = rotor_perm(X, x_pos)
        u = X_p[a]
        v = X_p[h]
        groups[(y_pos, z_pos)].append((u, v))

    total_errors = 0
    inner_maps = {}

    for yz_key, constraints in groups.items():
        inner_map = {}
        for u, v in constraints:
            if u == v:  # Fixed point
                total_errors += 10
                continue
            if u in inner_map:
                if inner_map[u] != v:
                    total_errors += 1
            else:
                inner_map[u] = v
            if v in inner_map:
                if inner_map[v] != u:
                    total_errors += 1
            else:
                inner_map[v] = u
        inner_maps[yz_key] = inner_map

    return total_errors == 0, total_errors, inner_maps

def search_x(x_notch, y_notch, max_time=20):
    """Search for X that minimizes Inner errors."""
    best_X = list(range(N))
    random.shuffle(best_X)
    _, best_errors, _ = validate_x_for_notches(best_X, x_notch, y_notch)

    start = time.time()

    while time.time() - start < max_time:
        X = list(range(N))
        random.shuffle(X)
        _, errors, _ = validate_x_for_notches(X, x_notch, y_notch)

        # Hill climb
        for _ in range(5000):
            i, j = random.sample(range(N), 2)
            X[i], X[j] = X[j], X[i]
            _, new_errors, _ = validate_x_for_notches(X, x_notch, y_notch)
            if new_errors <= errors:
                errors = new_errors
            else:
                X[i], X[j] = X[j], X[i]

            if errors == 0:
                break

        if errors < best_errors:
            best_errors = errors
            best_X = X[:]

        if best_errors == 0:
            break

    return best_X, best_errors

def full_search():
    """Search over all notch positions."""
    print("=== Sample-Constrained Search ===\n")

    # Analyze (x_notch, y_notch) combinations
    print("Finding promising notch combinations...")

    promising = []
    for x_notch in range(N):
        for y_notch in range(N):
            groups = get_yz_groups(x_notch, y_notch)
            # More groups = more complex, single group = simplest
            n_groups = len(groups)
            max_group_size = max(len(g) for g in groups.values())
            if max_group_size >= 20:  # Majority in one group
                promising.append((x_notch, y_notch, n_groups, max_group_size))

    promising.sort(key=lambda x: (-x[3], x[2]))  # Prefer large main group

    print(f"Found {len(promising)} promising combinations")
    for xn, yn, ng, mgs in promising[:5]:
        print(f"  X@{chr_idx(xn)}, Y@{chr_idx(yn)}: {ng} groups, max={mgs}")

    print("\n--- Searching ---")

    best_overall = float('inf')
    best_config = None

    for xn, yn, _, _ in promising[:20]:  # Try top 20
        print(f"\nX@{chr_idx(xn)}, Y@{chr_idx(yn)}:", end=" ")

        X, errors = search_x(xn, yn, max_time=5)

        if errors < best_overall:
            best_overall = errors
            best_config = (X, xn, yn)
            print(f"errors={errors} **BEST**")
        else:
            print(f"errors={errors}")

        if errors == 0:
            # Found valid X!
            valid, _, inner_maps = validate_x_for_notches(X, xn, yn)
            print(f"\n*** FOUND VALID X ***")
            print(f"X = {''.join(chr_idx(x) for x in X)}")
            print(f"X_notch = {chr_idx(xn)}, Y_notch = {chr_idx(yn)}")
            print(f"Inner groups: {len(inner_maps)}")

            for yz, inner_map in sorted(inner_maps.items()):
                coverage = len(inner_map)
                print(f"  Y@{chr_idx(yz[0])}, Z@{chr_idx(yz[1])}: {coverage}/26 coverage")
                if coverage == 26:
                    Inner = [inner_map[i] for i in range(N)]
                    print(f"    Inner = {''.join(chr_idx(x) for x in Inner)}")

            break

    print(f"\n=== Best Result ===")
    if best_config:
        X, xn, yn = best_config
        print(f"Best errors: {best_overall}")
        print(f"X = {''.join(chr_idx(x) for x in X)}")
        print(f"Notches: X@{chr_idx(xn)}, Y@{chr_idx(yn)}, Z@C")

if __name__ == "__main__":
    full_search()
