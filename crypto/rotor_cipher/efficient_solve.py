#!/usr/bin/env python3
"""
Efficient solver using constraint propagation and backtracking.

Key insight: For each character i in sample, we have:
  Inner[X(x_pos)[a_i]] = X(x_pos)[h_i]

This constrains both X and Inner. We can use propagation to reduce search space.
"""

import string
import random
import time
from collections import defaultdict
from itertools import permutations
import re

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

# (a, h) pairs from sample
sample_pairs = [(pb[idx(pt)], pb[idx(ct)]) for pt, ct in zip(sample_pt, sample_ct)]

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def get_positions(x_notch, y_notch):
    x_pos, y_pos, z_pos = idx('O'), idx('J'), idx('B')
    positions = []
    for i in range(len(sample_pt)):
        x_was = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was:
            y_was = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def derive_inner_constraints(X, x_notch, y_notch):
    """
    For given X and notches, derive Inner constraints from sample.
    Returns dict: (y_pos, z_pos) -> list of (u, v) tuples where Inner[u] = v
    """
    positions = get_positions(x_notch, y_notch)
    constraints = defaultdict(list)

    for i, ((a, h), (x_pos, y_pos, z_pos)) in enumerate(zip(sample_pairs, positions)):
        u = rotor_at_pos(X, x_pos, a)
        v = rotor_at_pos(X, x_pos, h)
        constraints[(y_pos, z_pos)].append((u, v, i))

    return constraints

def check_inner_constraints(constraints):
    """
    Check if Inner constraints are satisfiable.
    Returns (valid, inner_map, issues)
    """
    inner_map = {}
    issues = []

    for u, v, char_idx in constraints:
        # No fixed points
        if u == v:
            issues.append(f"fixed_point_{char_idx}")
            continue

        # Consistency
        if u in inner_map:
            if inner_map[u] != v:
                issues.append(f"inconsistent_{char_idx}")
                continue
        else:
            inner_map[u] = v

        # Involution
        if v in inner_map:
            if inner_map[v] != u:
                issues.append(f"not_involution_{char_idx}")
                continue
        else:
            inner_map[v] = u

    return len(issues) == 0, inner_map, issues

def score_x(X, x_notch, y_notch):
    """Score X based on Inner constraint satisfaction."""
    all_constraints = derive_inner_constraints(X, x_notch, y_notch)

    total_issues = 0
    total_coverage = 0

    for yz_key, constraints in all_constraints.items():
        valid, inner_map, issues = check_inner_constraints(constraints)
        total_issues += len(issues)
        total_coverage += len(inner_map)

    return -total_issues, total_coverage

def simulated_annealing_x(x_notch, y_notch, max_time=30):
    """Use simulated annealing to find X."""
    X = list(range(N))
    random.shuffle(X)

    score, coverage = score_x(X, x_notch, y_notch)

    best_X = X[:]
    best_score = score
    best_coverage = coverage

    T = 1.0
    T_min = 0.001
    alpha = 0.99

    start = time.time()
    iterations = 0

    while T > T_min and time.time() - start < max_time:
        iterations += 1

        # Random swap
        i, j = random.sample(range(N), 2)
        X[i], X[j] = X[j], X[i]

        new_score, new_coverage = score_x(X, x_notch, y_notch)

        # Accept if better or by probability
        delta = new_score - score
        if delta > 0 or random.random() < 2.71828 ** (delta / T):
            score = new_score
            coverage = new_coverage

            if score > best_score or (score == best_score and coverage > best_coverage):
                best_score = score
                best_coverage = coverage
                best_X = X[:]
        else:
            X[i], X[j] = X[j], X[i]

        T *= alpha

    return best_X, best_score, best_coverage

def verify_full(RX, RY, RZ, Ref, x_notch, y_notch):
    """Full encryption verification."""
    positions = get_positions(x_notch, y_notch)

    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = (rz_inv[(c + z_pos) % N] - z_pos) % N
        c = (ry_inv[(c + y_pos) % N] - y_pos) % N
        c = (rx_inv[(c + x_pos) % N] - x_pos) % N
        c = pb[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

def random_reflector():
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        ref[letters[i]], ref[letters[i+1]] = letters[i+1], letters[i]
    return ref

def search_yz_ref(X, Inner, x_notch, y_notch, y_pos, z_pos, max_time=10):
    """
    Given X and derived Inner (for specific y,z positions),
    search for Y, Z, Ref such that Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y at those positions.
    """
    best = 0
    best_config = None

    start = time.time()

    while time.time() - start < max_time:
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RY)
        random.shuffle(RZ)
        Ref = random_reflector()

        # Compute expected Inner
        Y_p = [rotor_at_pos(RY, y_pos, i) for i in range(N)]
        Z_p = [rotor_at_pos(RZ, z_pos, i) for i in range(N)]
        Y_p_inv = inverse(Y_p)
        Z_p_inv = inverse(Z_p)

        # Inner = Y_p_inv @ Z_p_inv @ Ref @ Z_p @ Y_p
        computed = [None] * N
        for x in range(N):
            c = Y_p[x]
            c = Z_p[c]
            c = Ref[c]
            c = Z_p_inv[c]
            c = Y_p_inv[c]
            computed[x] = c

        # Score against derived Inner
        matches = sum(1 for i in range(N) if Inner[i] is not None and computed[i] == Inner[i])

        if matches > best:
            best = matches
            best_config = (RY[:], RZ[:], Ref[:])

        # Also verify full encryption
        if best_config:
            RY, RZ, Ref = best_config
            full_matches = verify_full(X, RY, RZ, Ref, x_notch, y_notch)
            if full_matches == 35:
                return RY, RZ, Ref, full_matches

    return best_config[0] if best_config else None, best_config[1] if best_config else None, best_config[2] if best_config else None, best

def main():
    print("=== Efficient Constraint-Based Solver ===\n")

    # Analyze promising notch combinations
    promising = []
    for x_notch in range(N):
        for y_notch in range(N):
            positions = get_positions(x_notch, y_notch)
            yz_groups = defaultdict(int)
            for _, y, z in positions:
                yz_groups[(y, z)] += 1

            n_groups = len(yz_groups)
            max_size = max(yz_groups.values())

            # Prefer simple structures
            if n_groups <= 2 and max_size >= 25:
                promising.append((x_notch, y_notch, n_groups, max_size))

    print(f"Found {len(promising)} promising notch combinations\n")

    for x_n, y_n, n_groups, max_size in promising[:30]:
        print(f"X@{chr_idx(x_n)}, Y@{chr_idx(y_n)} ({n_groups} groups, max={max_size}):")

        # Find best X
        X, score, coverage = simulated_annealing_x(x_n, y_n, max_time=5)
        print(f"  Best X: score={score}, coverage={coverage}")

        if score == 0:
            # Get Inner constraints
            all_constraints = derive_inner_constraints(X, x_n, y_n)

            # Find the main group
            main_yz = max(all_constraints.keys(), key=lambda k: len(all_constraints[k]))
            valid, inner_map, _ = check_inner_constraints(all_constraints[main_yz])

            if valid and len(inner_map) >= 20:
                print(f"  Valid Inner derived! Coverage: {len(inner_map)}/26")
                print(f"  X = {''.join(chr_idx(x) for x in X)}")

                # Complete Inner if needed
                Inner = [inner_map.get(i) for i in range(N)]

                if len(inner_map) == 26:
                    Inner_full = [inner_map[i] for i in range(N)]
                    print(f"  Inner = {''.join(chr_idx(x) for x in Inner_full)}")

                    # Search for Y, Z, Ref
                    y_pos, z_pos = main_yz
                    RY, RZ, Ref, matches = search_yz_ref(X, Inner_full, x_n, y_n, y_pos, z_pos, max_time=10)

                    if matches == 35:
                        print(f"\n*** SOLUTION FOUND ***")
                        print(f"RX: {''.join(chr_idx(x) for x in X)}")
                        print(f"RY: {''.join(chr_idx(x) for x in RY)}")
                        print(f"RZ: {''.join(chr_idx(x) for x in RZ)}")
                        pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                       for i in range(N) if i < Ref[i]])
                        print(f"Ref: {pairs}")
                        print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")
                        return

    print("\nNo solution found.")

if __name__ == "__main__":
    main()
