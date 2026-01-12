#!/usr/bin/env python3
"""
Solver using fixed point constraints to narrow down rotor wirings.

Key insight: Within a group where only R1 changes:
- All permutations are conjugates of the same Inner by R1 at different positions.
- The Inner has 2 fixed points F1, F2.
- At position p, the permutation M_p has fixed points R1(p)^(-1)(F1), R1(p)^(-1)(F2).

By observing the fixed points at different positions, we can constrain R1.
"""

import string
import numpy as np
from collections import defaultdict
import re
from itertools import combinations, product

ALPHA = string.ascii_uppercase
N = 26

def idx(c):
    return ord(c) - ord('A')

def chr_idx(i):
    return chr(ord('A') + i)

def parse_log(filename):
    with open(filename, 'r') as f:
        content = f.read()

    sample_pt = re.search(r'Sample Plaintext: ([A-Z]+)', content).group(1)
    sample_ct = re.search(r'Sample Ciphertext: ([A-Z]+)', content).group(1)

    days = []
    current_day = None

    for line in content.split('\n'):
        line = line.strip()
        if not line:
            continue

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
            if match:
                current_day['messages'].append((match.group(1), match.group(2)))

    return sample_pt, sample_ct, days

def build_complete_perms(days, sample_pt, sample_ct):
    by_state = defaultdict(dict)

    # Sample data
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                positions = ((idx(setting[0]) + 1 + pos) % N, idx(setting[1]), idx(setting[2]))
                key = (order, positions)
                by_state[key][pb[idx(msg[pos])]] = pb[idx(ct[pos])]

    # Complete involutions
    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]
    return complete

def get_fixed_points(perm):
    return tuple(sorted(i for i in range(N) if perm[i] == i))

def group_by_inner_state(complete_perms):
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))
    return groups

def rotor_forward(rotor_base, x, pos):
    entry = (x + pos) % N
    return (rotor_base[entry] - pos) % N

def rotor_backward(rotor_base, rotor_inv, x, pos):
    entry = (x + pos) % N
    return (rotor_inv[entry] - pos) % N

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm):
        inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def solve_rotor_from_fixed_points(group_data, verbose=False):
    """
    Given a group with (r1_pos, perm, fixed_points) tuples,
    try to find R1_base that makes them consistent.
    """
    if len(group_data) < 2:
        return []

    # Try all possible Inner fixed points
    candidates = []

    for F1, F2 in combinations(range(N), 2):
        # For each position, the observed fixed points map to {F1, F2}
        constraints = {}  # rotor_base[i] -> j
        valid = True

        for r1_pos, perm, (f1, f2) in group_data:
            # R1(r1_pos)(f1) ∈ {F1, F2} and R1(r1_pos)(f2) ∈ {F1, F2}
            # R1(r1_pos)(x) = (R1_base[(x + r1_pos) mod 26] - r1_pos) mod 26

            # If R1(r1_pos)(f1) = F1, then R1_base[(f1 + r1_pos) mod 26] = (F1 + r1_pos) mod 26
            # If R1(r1_pos)(f1) = F2, then R1_base[(f1 + r1_pos) mod 26] = (F2 + r1_pos) mod 26

            # Try both assignments
            assign1_valid = True
            assign2_valid = True

            # Assignment 1: f1 -> F1, f2 -> F2
            idx1 = (f1 + r1_pos) % N
            val1 = (F1 + r1_pos) % N
            idx2 = (f2 + r1_pos) % N
            val2 = (F2 + r1_pos) % N

            if idx1 in constraints and constraints[idx1] != val1:
                assign1_valid = False
            if idx2 in constraints and constraints[idx2] != val2:
                assign1_valid = False
            if idx1 == idx2:  # Would require same input to have two outputs
                assign1_valid = False

            # Assignment 2: f1 -> F2, f2 -> F1
            val1_alt = (F2 + r1_pos) % N
            val2_alt = (F1 + r1_pos) % N

            if idx1 in constraints and constraints[idx1] != val1_alt:
                assign2_valid = False
            if idx2 in constraints and constraints[idx2] != val2_alt:
                assign2_valid = False

            if not assign1_valid and not assign2_valid:
                valid = False
                break

            # Add constraints (prefer assign1 if both valid)
            if assign1_valid:
                constraints[idx1] = val1
                constraints[idx2] = val2
            else:
                constraints[idx1] = val1_alt
                constraints[idx2] = val2_alt

        if valid and len(constraints) > 0:
            # Check if constraints form a valid partial permutation
            used_vals = set(constraints.values())
            if len(used_vals) == len(constraints):  # All values distinct
                candidates.append((F1, F2, constraints))

    return candidates

def extend_to_full_rotor(constraints, group_data):
    """
    Try to extend partial constraints to a full rotor permutation
    that is consistent with all permutations in the group.
    """
    # Build partial rotor
    rotor_base = [None] * N
    for i, j in constraints.items():
        rotor_base[i] = j

    # Fill in remaining entries
    used = set(constraints.values())
    remaining = [i for i in range(N) if i not in used]
    empty = [i for i in range(N) if rotor_base[i] is None]

    if len(remaining) != len(empty):
        return None

    # Try all permutations of remaining values (expensive!)
    from itertools import permutations

    # Limit search for now
    if len(remaining) > 10:
        return None  # Too many to enumerate

    for perm in permutations(remaining):
        test_rotor = rotor_base[:]
        for i, v in zip(empty, perm):
            test_rotor[i] = v

        # Check consistency
        if check_rotor_consistency(test_rotor, group_data):
            return test_rotor

    return None

def check_rotor_consistency(rotor_base, group_data):
    """Check if rotor is consistent with all permutations in group."""
    rotor_inv = compute_inverse(rotor_base)

    # Compute Inner from first permutation
    r1_pos0, perm0, _ = group_data[0]
    R1_perm = [rotor_forward(rotor_base, x, r1_pos0) for x in range(N)]
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

    # Check other positions
    for r1_pos, perm, _ in group_data[1:]:
        R1_p = [rotor_forward(rotor_base, x, r1_pos) for x in range(N)]
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        if expected != perm:
            return False
    return True

def main():
    print("=== Loading Data ===")
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    print("\n=== Grouping by Inner State ===")
    groups = group_by_inner_state(complete_perms)

    print("\n=== Solving for Rotors ===")
    for group_key, group_data in sorted(groups.items()):
        order, r2, r3 = group_key
        first_rotor = order[0]
        positions = sorted(d[0] for d in group_data)
        fixed_at_positions = [(chr_idx(d[0]), d[2]) for d in group_data]

        print(f"\n{first_rotor} first, R2@{chr_idx(r2)}, R3@{chr_idx(r3)}: {len(group_data)} perms")
        for pos, fixed in sorted(fixed_at_positions):
            print(f"  R1@{pos}: fixed = {{{chr_idx(fixed[0])}, {chr_idx(fixed[1])}}}")

        candidates = solve_rotor_from_fixed_points(group_data, verbose=True)
        print(f"  Found {len(candidates)} candidate (F1, F2) pairs with consistent constraints")

        for F1, F2, constraints in candidates[:3]:  # Show first 3
            print(f"    F1={chr_idx(F1)}, F2={chr_idx(F2)}: {len(constraints)} constraints")

            # Try to extend to full rotor
            if len(constraints) >= 4:
                full_rotor = extend_to_full_rotor(constraints, group_data)
                if full_rotor:
                    print(f"      FOUND FULL ROTOR: {''.join(chr_idx(r) for r in full_rotor)}")

if __name__ == "__main__":
    main()
