#!/usr/bin/env python3
"""
Direct solver using sample encryption as main constraint.
Exhaustively search for X notch position, then derive Inner and verify.
"""

import string
import random
import time
from itertools import permutations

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
sample_setting = ['O', 'J', 'B']  # X@O, Y@J, Z@B

# Build plugboard
pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

# Get (a, h) pairs from sample
sample_pairs = [(pb[idx(pt)], pb[idx(ct)]) for pt, ct in zip(sample_pt, sample_ct)]

def get_positions(x_notch, y_notch):
    """Get (x, y, z) positions for each sample character."""
    x_pos = idx(sample_setting[0])  # O = 14
    y_pos = idx(sample_setting[1])  # J = 9
    z_pos = idx(sample_setting[2])  # B = 1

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

def derive_inner_constraints(X, x_notch, y_notch):
    """
    Derive Inner constraints from sample.
    Returns dict mapping (y_pos, z_pos) -> list of (u, v) pairs where Inner[u] = v.
    """
    positions = get_positions(x_notch, y_notch)
    constraints_by_yz = {}

    for i, ((a, h), (x_pos, y_pos, z_pos)) in enumerate(zip(sample_pairs, positions)):
        X_p = rotor_perm(X, x_pos)
        u = X_p[a]  # Inner[u] = v
        v = X_p[h]

        yz_key = (y_pos, z_pos)
        if yz_key not in constraints_by_yz:
            constraints_by_yz[yz_key] = []
        constraints_by_yz[yz_key].append((u, v))

    return constraints_by_yz

def validate_inner_constraints(constraints):
    """Check if Inner constraints are consistent with a valid involution."""
    inner_map = {}
    for u, v in constraints:
        # No fixed points
        if u == v:
            return False, "fixed_point"
        # Consistency
        if u in inner_map:
            if inner_map[u] != v:
                return False, "inconsistent"
        else:
            inner_map[u] = v
        # Involution property
        if v in inner_map:
            if inner_map[v] != u:
                return False, "not_involution"
        else:
            inner_map[v] = u

    return True, inner_map

def count_inner_coverage(inner_map):
    """Count how many positions are covered by Inner."""
    return len(inner_map)

def search_for_x(x_notch, y_notch, max_time=30):
    """Search for X that gives valid Inner constraints."""

    best_X = None
    best_coverage = 0
    valid_found = 0

    start = time.time()
    trials = 0

    while time.time() - start < max_time:
        trials += 1
        X = list(range(N))
        random.shuffle(X)

        # Hill climb to maximize coverage
        constraints_by_yz = derive_inner_constraints(X, x_notch, y_notch)

        # Get main group (most constraints)
        main_yz = max(constraints_by_yz.keys(), key=lambda k: len(constraints_by_yz[k]))
        main_constraints = constraints_by_yz[main_yz]

        valid, result = validate_inner_constraints(main_constraints)
        if not valid:
            coverage = 0
        else:
            coverage = count_inner_coverage(result)

        # Hill climb
        no_improve = 0
        while no_improve < 1000 and time.time() - start < max_time:
            i, j = random.sample(range(N), 2)
            X[i], X[j] = X[j], X[i]

            constraints_by_yz = derive_inner_constraints(X, x_notch, y_notch)
            main_constraints = constraints_by_yz[main_yz]

            valid, result = validate_inner_constraints(main_constraints)
            if not valid:
                new_coverage = 0
            else:
                new_coverage = count_inner_coverage(result)

            if new_coverage > coverage:
                coverage = new_coverage
                no_improve = 0
            elif new_coverage == coverage and valid:
                no_improve += 1
            else:
                X[i], X[j] = X[j], X[i]
                no_improve += 1

        if coverage > best_coverage:
            best_coverage = coverage
            best_X = X[:]
            print(f"  Trial {trials}: coverage={coverage}/26")

        if coverage == 26:
            valid_found += 1
            print(f"  FULL COVERAGE: X={''.join(chr_idx(x) for x in X)}")
            if valid_found >= 3:
                return best_X, best_coverage

    return best_X, best_coverage

def full_encryption_test(RX, RY, RZ, Ref, x_notch, y_notch):
    """Test full encryption against sample."""
    positions = get_positions(x_notch, y_notch)
    matches = 0

    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(sample_pt[i])]

        X_p = rotor_perm(RX, x_pos)
        Y_p = rotor_perm(RY, y_pos)
        Z_p = rotor_perm(RZ, z_pos)
        X_inv = inverse(X_p)
        Y_inv = inverse(Y_p)
        Z_inv = inverse(Z_p)

        c = X_p[c]
        c = Y_p[c]
        c = Z_p[c]
        c = Ref[c]
        c = Z_inv[c]
        c = Y_inv[c]
        c = X_inv[c]
        c = pb[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

print("=== Direct Sample Solver ===\n")

# First, let's understand the Y positions during sample
# If Y doesn't step, all sample chars have same (y_pos, z_pos) = (J, B) = (9, 1)
# Y starts at J (9), Z starts at B (1)

print("Analyzing Y stepping scenarios:")
for x_notch in range(N):
    for y_notch in range(N):
        positions = get_positions(x_notch, y_notch)
        yz_sets = set((y, z) for x, y, z in positions)
        if len(yz_sets) == 1:
            print(f"  X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}: Y doesn't step during sample")

print("\n--- Searching for X ---")

# Try X notch positions where Y doesn't step (simplest case first)
for x_notch in range(N):
    # Quick check: does Y step?
    positions = get_positions(x_notch, 25)  # Y notch at Z (unlikely to trigger)
    yz_sets = set((y, z) for x, y, z in positions)

    if len(yz_sets) == 1:
        print(f"\nX_notch={chr_idx(x_notch)} (Y doesn't step):")
        X, coverage = search_for_x(x_notch, 25, max_time=10)
        if coverage == 26 and X:
            print(f"  Found X with full coverage!")
            # Derive Inner
            constraints_by_yz = derive_inner_constraints(X, x_notch, 25)
            main_yz = max(constraints_by_yz.keys(), key=lambda k: len(constraints_by_yz[k]))
            valid, inner_map = validate_inner_constraints(constraints_by_yz[main_yz])

            if valid and len(inner_map) == 26:
                Inner = [inner_map[i] for i in range(N)]
                print(f"  Inner = {''.join(chr_idx(x) for x in Inner)}")

                # Inner = Y_inv @ Z_inv @ Ref @ Z @ Y
                # at y_pos=9, z_pos=1

print("\n--- Done ---")
