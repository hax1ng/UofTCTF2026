#!/usr/bin/env python3
"""
Solve rotor cipher using involution constraint.

Key insight from analysis:
- For the sample, Inner[X[a_i]] = X[h_i] where a_i = pb[pt_i], h_i = pb^(-1)[ct_i]
- Inner must be an involution with no fixed points (13 disjoint swap pairs)
- This dramatically constrains valid X candidates
"""

import string
import re
from collections import defaultdict
import random
from itertools import permutations

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm): inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def rotor_forward_perm(rotor_base, pos):
    """Compute rotor permutation at position pos."""
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

# Known data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']  # X@O, Y@J, Z@B
sample_order = ['X', 'Y', 'Z']

# Z notch at C (verified in analysis)
Z_NOTCH = 2

def get_sample_pairs():
    """Get (a, h) pairs from sample: a = pb[pt], h = pb_inv[ct]."""
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    pairs = []
    for i in range(len(sample_pt)):
        a = pb[idx(sample_pt[i])]  # pb[pt]
        h = pb[idx(sample_ct[i])]  # pb_inv[ct] = pb[ct] for involution
        pairs.append((a, h))
    return pairs

def get_x_positions(x_start, x_notch, y_start, y_notch, z_start, length):
    """
    Get (x_pos, y_pos, z_pos) for each character position.

    Stepping: before each char, X steps. If X was at notch, Y steps.
              If Y was at notch (when it stepped), Z steps.
    """
    positions = []
    x_pos, y_pos, z_pos = x_start, y_start, z_start

    for i in range(length):
        # Step before processing char
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N

        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N

            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        positions.append((x_pos, y_pos, z_pos))

    return positions

def check_inner_involution(X_base, x_notch, y_notch):
    """
    Check if X produces a valid Inner (involution with no fixed points).

    For each char i in sample:
      Inner[X_p(a_i)] = X_p(h_i)  where p is x position at char i

    Inner must satisfy:
      - Inner[x] = y implies Inner[y] = x (involution)
      - Inner[x] != x for all x (no fixed points)
      - Exactly 13 disjoint pairs cover all 26 letters
    """
    pairs = get_sample_pairs()
    x_start = idx(sample_setting[0])
    y_start = idx(sample_setting[1])
    z_start = idx(sample_setting[2])

    positions = get_x_positions(x_start, x_notch, y_start, y_notch, z_start, len(pairs))

    inner_map = {}  # X[a] -> X[h] mapping

    for i, ((a, h), (x_pos, y_pos, z_pos)) in enumerate(zip(pairs, positions)):
        X_p = rotor_forward_perm(X_base, x_pos)
        x_a = X_p[a]
        x_h = X_p[h]

        # Fixed point check
        if x_a == x_h:
            return False, None

        # Consistency check
        if x_a in inner_map:
            if inner_map[x_a] != x_h:
                return False, None
        else:
            inner_map[x_a] = x_h

        if x_h in inner_map:
            if inner_map[x_h] != x_a:
                return False, None
        else:
            inner_map[x_h] = x_a

    # Check if we have complete coverage (all 26 letters)
    if len(inner_map) != 26:
        return True, inner_map  # Valid so far but incomplete

    # Verify it's a proper involution
    for x, y in inner_map.items():
        if inner_map[y] != x:
            return False, None

    return True, inner_map

def search_X_with_involution(x_notch, y_notch, max_iter=100000):
    """Search for X rotor that produces valid Inner."""
    best_X = None
    best_coverage = 0

    for iteration in range(max_iter):
        X = list(range(N))
        random.shuffle(X)

        valid, inner_map = check_inner_involution(X, x_notch, y_notch)

        if valid and inner_map:
            coverage = len(inner_map)
            if coverage > best_coverage:
                best_coverage = coverage
                best_X = X[:]
                print(f"  Iter {iteration}: coverage={coverage}, X={''.join(chr_idx(x) for x in X)}")

            if coverage == 26:
                return X, inner_map

    return best_X, None

def hill_climb_X(x_notch, y_notch, max_restarts=10):
    """Hill climb to find X with valid Inner."""
    for restart in range(max_restarts):
        X = list(range(N))
        random.shuffle(X)

        valid, inner_map = check_inner_involution(X, x_notch, y_notch)
        coverage = len(inner_map) if inner_map else 0

        no_improve = 0
        while no_improve < 50000:
            i, j = random.sample(range(N), 2)
            new_X = X[:]
            new_X[i], new_X[j] = new_X[j], new_X[i]

            new_valid, new_inner = check_inner_involution(new_X, x_notch, y_notch)
            new_coverage = len(new_inner) if new_valid and new_inner else 0

            # Accept if better or equal (for exploration)
            if new_valid and new_coverage >= coverage:
                if new_coverage > coverage:
                    X, coverage, inner_map = new_X, new_coverage, new_inner
                    no_improve = 0
                    print(f"  Restart {restart}, coverage={coverage}")
                    if coverage == 26:
                        return X, inner_map
                else:
                    X, inner_map = new_X, new_inner
                    no_improve += 1
            else:
                no_improve += 1

        print(f"Restart {restart} ended with coverage={coverage}")

    return None, None

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()
    days = []
    current_day = None
    for line in content.split('\n'):
        line = line.strip()
        if not line: continue
        if line[0].isdigit() and 'rotor:' in line:
            match = re.match(r"(\d+): rotor: \['([XYZ])', '([XYZ])', '([XYZ])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]", line)
            if match:
                current_day = {
                    'day': int(match.group(1)),
                    'rotor_order': [match.group(2), match.group(3), match.group(4)],
                    'plugboard': list(re.findall(r"\('([A-Z])', '([A-Z])'\)", match.group(5))),
                    'setting': [match.group(6), match.group(7), match.group(8)],
                    'messages': []
                }
                days.append(current_day)
        elif current_day and 'msg:' in line:
            match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match: current_day['messages'].append((match.group(1), match.group(2)))
    return days

def test_encryption(RX, RY, RZ, Ref, x_notch, y_notch, z_notch):
    """Test if configuration produces correct sample encryption."""
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    # Build reflector permutation
    ref_perm = list(range(N))
    for a, b in Ref:
        ref_perm[idx(a)], ref_perm[idx(b)] = idx(b), idx(a)

    x_start = idx(sample_setting[0])
    y_start = idx(sample_setting[1])
    z_start = idx(sample_setting[2])

    positions = get_x_positions(x_start, x_notch, y_start, y_notch, z_start, len(sample_pt))

    result = []
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        # Get rotors at current positions
        X_p = rotor_forward_perm(RX, x_pos)
        Y_p = rotor_forward_perm(RY, y_pos)
        Z_p = rotor_forward_perm(RZ, z_pos)
        X_inv = compute_inverse(X_p)
        Y_inv = compute_inverse(Y_p)
        Z_inv = compute_inverse(Z_p)

        # Encrypt: pb -> X -> Y -> Z -> Ref -> Z_inv -> Y_inv -> X_inv -> pb
        c = idx(sample_pt[i])
        c = pb[c]
        c = X_p[c]
        c = Y_p[c]
        c = Z_p[c]
        c = ref_perm[c]
        c = Z_inv[c]
        c = Y_inv[c]
        c = X_inv[c]
        c = pb[c]
        result.append(chr_idx(c))

    matches = sum(1 for a, b in zip(result, sample_ct) if a == b)
    return ''.join(result), matches

def derive_inner_from_sample(X_base, x_notch, y_notch):
    """Derive Inner permutation from sample using given X."""
    pairs = get_sample_pairs()
    x_start = idx(sample_setting[0])
    y_start = idx(sample_setting[1])
    z_start = idx(sample_setting[2])

    positions = get_x_positions(x_start, x_notch, y_start, y_notch, z_start, len(pairs))

    inner = [None] * N

    for i, ((a, h), (x_pos, _, _)) in enumerate(zip(pairs, positions)):
        X_p = rotor_forward_perm(X_base, x_pos)
        x_a = X_p[a]
        x_h = X_p[h]

        inner[x_a] = x_h
        inner[x_h] = x_a

    return inner

def inner_to_ref_pairs(inner):
    """Convert inner permutation to sorted reflector pairs."""
    if None in inner:
        return None
    pairs = []
    used = set()
    for i in range(N):
        if i not in used:
            j = inner[i]
            if i != j:
                pairs.append((min(chr_idx(i), chr_idx(j)), max(chr_idx(i), chr_idx(j))))
                used.add(i)
                used.add(j)
    return sorted(pairs) if len(pairs) == 13 else None

def main():
    print("=== Rotor Cipher Solver - Involution Constraint ===\n")

    # The sample uses XYZ order, so Inner = Y_inv @ Z_inv @ Ref @ Z @ Y
    # at positions y_start and z_start (which stay fixed if X notch doesn't trigger)

    # Try different X notch positions
    # Note: Analysis says sample covers all 26 X positions (35 chars with X@O)
    # X starts at O (14), after 35 chars X has cycled through all positions

    print("Searching for X with valid Inner involution...")

    # We know Z_notch = 2 (C). Try different X and Y notches.
    for x_notch in range(N):
        for y_notch in range(N):
            print(f"\nTrying X_notch={chr_idx(x_notch)}, Y_notch={chr_idx(y_notch)}...")

            X, inner = hill_climb_X(x_notch, y_notch, max_restarts=3)

            if inner and len(inner) == 26:
                print(f"  FOUND valid X: {''.join(chr_idx(x) for x in X)}")
                print(f"  Inner: {''.join(chr_idx(inner[i]) for i in range(N))}")

                # The Inner is Y_inv @ Z_inv @ Ref @ Z @ Y at fixed positions
                # We need to find Y, Z, Ref from this

                # For now, let's verify this X produces valid Inner
                inner_list = [inner[i] for i in range(N)]
                ref_pairs = inner_to_ref_pairs(inner_list)
                if ref_pairs:
                    print(f"  Potential Ref pairs: {ref_pairs}")

if __name__ == "__main__":
    main()
