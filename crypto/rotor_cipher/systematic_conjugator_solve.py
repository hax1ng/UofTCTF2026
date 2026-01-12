#!/usr/bin/env python3
"""
Systematic conjugator enumeration.

For ONE pair of consecutive permutations (p, p+1), systematically enumerate
all possible conjugators D, derive the implied rotor constraints,
and check against OTHER pairs.

The number of conjugators between two involutions with same cycle structure:
- 2 ways to match fixed points
- 12! ways to match 2-cycles
- 2^12 ways to orient each cycle

Total: 2 * 12! * 4096 = 3.9 * 10^12 - too many to enumerate completely.

BUT: We can prune based on constraints from multiple pairs.

Strategy:
1. Take TWO pairs (p->p+1) and (q->q+1) from SAME group
2. The rotor constraints from both must be CONSISTENT
3. This drastically prunes the search space
"""

import string
import re
from collections import defaultdict
from itertools import permutations, product
import random
from typing import List, Dict, Set, Tuple

ALPHA = string.ascii_uppercase
N = 26

def idx(c: str) -> int:
    return ord(c) - ord('A')

def chr_idx(i: int) -> str:
    return chr(ord('A') + i)

def parse_log(filename: str):
    days = []
    current_day = None
    sample_pt = None
    sample_ct = None

    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if line.startswith('Sample Plaintext:'):
                sample_pt = line.split(': ')[1]
            elif line.startswith('Sample Ciphertext:'):
                sample_ct = line.split(': ')[1]
            elif not line or line.startswith('Sample') or line.startswith('Begin'):
                continue
            elif line[0].isdigit() and 'rotor:' in line:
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
            elif current_day is not None and 'msg:' in line:
                match = re.match(r"\s*(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
                if match:
                    current_day['messages'].append((match.group(2), match.group(3)))

    return days, sample_pt, sample_ct

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm):
        inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def build_complete_permutations(days, sample_pt, sample_ct):
    by_state = defaultdict(dict)

    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start, y_pos, z_pos = idx('O'), idx('J'), idx('B')

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, y_pos, z_pos))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                key = (order, (r1_pos, idx(setting[1]), idx(setting[2])))
                by_state[key][pb[idx(msg[pos])]] = pb[idx(ct[pos])]

    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]

    return complete

def group_by_inner_state(complete_perms):
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1_pos, r2_pos, r3_pos) = key
        groups[(order, r2_pos, r3_pos)].append((r1_pos, perm))
    for k in groups:
        groups[k].sort()
    return groups

def get_consecutive_pairs(group_data):
    """Get pairs of consecutive positions from a group."""
    pairs = []
    pos_map = {p: perm for p, perm in group_data}
    pos_list = sorted(pos_map.keys())

    for i in range(len(pos_list) - 1):
        p = pos_list[i]
        q = pos_list[i + 1]
        if (q - p) % N == 1:
            pairs.append((p, pos_map[p], q, pos_map[q]))

    return pairs

def get_involution_structure(perm):
    """Get fixed points and 2-cycles of an involution."""
    fixed = []
    cycles = []
    seen = set()

    for i in range(N):
        if i in seen:
            continue
        j = perm[i]
        if i == j:
            fixed.append(i)
        else:
            cycles.append((min(i, j), max(i, j)))
            seen.add(j)
        seen.add(i)

    return fixed, cycles

def rotor_constraints_from_D(p, D):
    """
    From D and position p, derive rotor constraints.

    D = R(p+1)^{-1} @ R(p) implies:
    R[(D(x) + p + 1) % N] = R[(x + p) % N] + 1 (mod N)

    Let a = (x + p) % N, b = (D(x) + p + 1) % N
    Then: R[b] - R[a] = 1 (mod 26)
    """
    constraints = set()
    for x in range(N):
        a = (x + p) % N
        b = (D[x] + p + 1) % N
        # R[b] = R[a] + 1 (mod 26)
        # Encode as (a, b) meaning R[b] - R[a] = 1
        constraints.add((a, b))
    return constraints

def check_constraint_consistency(constraint_sets):
    """
    Check if multiple constraint sets can be satisfied by a single rotor.

    Each set has constraints (a, b) meaning R[b] = R[a] + 1.
    Build a graph and check for cycles.
    """
    # Union all constraints
    all_constraints = set()
    for cs in constraint_sets:
        all_constraints.update(cs)

    # Build adjacency: a -> b means R[b] = R[a] + 1
    forward = defaultdict(set)
    for a, b in all_constraints:
        forward[a].add(b)

    # Check for consistent assignment
    # R[0] = 0, propagate
    R = [None] * N
    R[0] = 0

    queue = [0]
    visited = {0}

    while queue:
        curr = queue.pop(0)
        curr_val = R[curr]

        for b in forward[curr]:
            expected = (curr_val + 1) % N
            if R[b] is None:
                R[b] = expected
                if b not in visited:
                    visited.add(b)
                    queue.append(b)
            elif R[b] != expected:
                return False, None

    # Check if complete
    if None in R:
        return None, R  # Incomplete

    # Check if valid permutation
    if len(set(R)) != N:
        return False, None

    return True, R

def enumerate_conjugators_partial(M_p, M_q, fixed_p, fixed_q, cycles_p, cycles_q,
                                   fp_mapping, cycle_perm_idx, max_orient=None):
    """
    Enumerate conjugators with fixed point mapping and cycle permutation.

    We still enumerate 2^12 orientations, but can prune early.
    """
    D = [None] * N

    # Fixed point mapping
    D[fixed_p[0]] = fixed_q[fp_mapping[0]]
    D[fixed_p[1]] = fixed_q[fp_mapping[1]]

    # Cycle permutation
    perm_cycles_q = [cycles_q[i] for i in cycle_perm_idx]

    # Enumerate orientations (2^12 possibilities)
    # To make this tractable, sample randomly
    num_cycles = len(cycles_p)

    if max_orient is None:
        max_orient = min(4096, 2 ** num_cycles)

    for orient_idx in range(max_orient):
        D_copy = D[:]

        for i, (a_p, b_p) in enumerate(cycles_p):
            a_q, b_q = perm_cycles_q[i]

            # Use bits of orient_idx to determine orientation
            if orient_idx & (1 << i):
                D_copy[a_p] = b_q
                D_copy[b_p] = a_q
            else:
                D_copy[a_p] = a_q
                D_copy[b_p] = b_q

        # Verify it's a valid conjugator
        D_inv = compute_inverse(D_copy)
        computed = compose(D_copy, compose(M_p, D_inv))
        if computed == M_q:
            yield D_copy

def search_with_two_pairs(p1, M_p1, q1, M_q1, p2, M_p2, q2, M_q2, max_cycle_perms=10000):
    """
    Use two consecutive pairs to find consistent rotor.

    For each conjugator D1 for pair 1, derive constraints.
    For each conjugator D2 for pair 2, derive constraints.
    Check if combined constraints are consistent.
    """
    fixed_p1, cycles_p1 = get_involution_structure(M_p1)
    fixed_q1, cycles_q1 = get_involution_structure(M_q1)
    fixed_p2, cycles_p2 = get_involution_structure(M_p2)
    fixed_q2, cycles_q2 = get_involution_structure(M_q2)

    print(f"  Pair 1: {len(cycles_p1)} cycles, 2 fixed points")
    print(f"  Pair 2: {len(cycles_p2)} cycles, 2 fixed points")

    # Enumerate fixed point mappings for both (2 choices each)
    fp_mappings = [(0, 1), (1, 0)]

    found_rotors = []

    for fp1 in fp_mappings:
        for fp2 in fp_mappings:
            # Sample cycle permutations
            for _ in range(max_cycle_perms):
                # Random cycle permutation for pair 1
                perm1 = list(range(len(cycles_p1)))
                random.shuffle(perm1)

                # Random cycle permutation for pair 2
                perm2 = list(range(len(cycles_p2)))
                random.shuffle(perm2)

                # Enumerate some orientations and check consistency
                for D1 in enumerate_conjugators_partial(M_p1, M_q1, fixed_p1, fixed_q1,
                                                         cycles_p1, cycles_q1, fp1, perm1, max_orient=16):
                    constraints1 = rotor_constraints_from_D(p1, D1)

                    for D2 in enumerate_conjugators_partial(M_p2, M_q2, fixed_p2, fixed_q2,
                                                             cycles_p2, cycles_q2, fp2, perm2, max_orient=16):
                        constraints2 = rotor_constraints_from_D(p2, D2)

                        consistent, R = check_constraint_consistency([constraints1, constraints2])

                        if consistent is True:
                            found_rotors.append(R)
                            if len(found_rotors) <= 3:
                                print(f"    Found consistent rotor: {''.join(chr_idx(r) for r in R)}")

                        if len(found_rotors) >= 10:
                            return found_rotors

    return found_rotors

def main():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)

    print("\n=== Searching for Rotors ===")

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n--- Rotor {rotor_name} ---")

        # Find groups with this rotor as first
        relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name]

        for group_key, group_data in relevant:
            pairs = get_consecutive_pairs(group_data)
            if len(pairs) >= 2:
                print(f"\nGroup {group_key}: {len(pairs)} consecutive pairs")

                # Use first two pairs
                p1, M_p1, q1, M_q1 = pairs[0]
                p2, M_p2, q2, M_q2 = pairs[1]

                print(f"  Using pairs: {chr_idx(p1)}->{chr_idx(q1)} and {chr_idx(p2)}->{chr_idx(q2)}")

                found = search_with_two_pairs(p1, M_p1, q1, M_q1, p2, M_p2, q2, M_q2,
                                              max_cycle_perms=5000)

                if found:
                    print(f"  Found {len(found)} candidate rotor(s)!")
                else:
                    print(f"  No consistent rotor found in sample")

if __name__ == "__main__":
    random.seed(42)
    main()
