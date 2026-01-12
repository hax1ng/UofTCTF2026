#!/usr/bin/env python3
"""
Solver using the conjugacy relationship between consecutive permutations.

Key insight: For consecutive first rotor positions p and p+1 (with same R2, R3):
M_{p+1} = D @ M_p @ D^(-1)
where D = R1(p+1) @ R1(p)^(-1) is determined by R1's wiring.

By finding D from the observed permutations, we can deduce R1's wiring.
"""

import string
import numpy as np
from collections import defaultdict
import re
from itertools import permutations

ALPHA = string.ascii_uppercase
N = 26

def idx(c):
    return ord(c) - ord('A')

def chr_idx(i):
    return chr(ord('A') + i)

def parse_log(filename):
    with open(filename, 'r') as f:
        content = f.read()

    sample_pt_match = re.search(r'Sample Plaintext: ([A-Z]+)', content)
    sample_ct_match = re.search(r'Sample Ciphertext: ([A-Z]+)', content)
    sample_pt = sample_pt_match.group(1) if sample_pt_match else None
    sample_ct = sample_ct_match.group(1) if sample_ct_match else None

    days = []
    current_day = None

    for line in content.split('\n'):
        line = line.strip()
        if not line:
            continue

        if line[0].isdigit() and 'rotor:' in line:
            match = re.match(r"(\d+): rotor: \['([XYZ])', '([XYZ])', '([XYZ])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]", line)
            if match:
                day_num = int(match.group(1))
                rotor_order = [match.group(2), match.group(3), match.group(4)]
                pb_str = match.group(5)
                setting = [match.group(6), match.group(7), match.group(8)]
                plugboard = list(re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str))

                current_day = {
                    'day': day_num,
                    'rotor_order': rotor_order,
                    'plugboard': plugboard,
                    'setting': setting,
                    'messages': []
                }
                days.append(current_day)

        elif current_day is not None and 'msg:' in line:
            match = re.match(r"\s*(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match:
                msg = match.group(2)
                ct = match.group(3)
                current_day['messages'].append((msg, ct))

    return sample_pt, sample_ct, days

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm):
        inv[p] = i
    return inv

def compose(p1, p2):
    """Compose two permutations: result(x) = p1(p2(x))"""
    return [p1[p2[i]] for i in range(N)]

def complete_involution(partial):
    """Complete a partial involution"""
    perm = list(partial)
    changed = True
    while changed:
        changed = False
        for i in range(N):
            if perm[i] is not None:
                j = perm[i]
                if perm[j] is None:
                    perm[j] = i
                    changed = True
                elif perm[j] != i:
                    return None
    return perm

def build_complete_perms(days, sample_pt, sample_ct):
    """Build complete permutations from all data"""
    by_state = defaultdict(dict)

    # Sample data
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start = idx('O')
    y_pos = idx('J')
    z_pos = idx('B')

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, y_pos, z_pos))
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]
        by_state[key][pt_inner] = ct_inner

    # Daily data
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        plugboard = day['plugboard']

        pb = list(range(N))
        for a, b in plugboard:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                r2_pos = idx(setting[1])
                r3_pos = idx(setting[2])

                key = (order, (r1_pos, r2_pos, r3_pos))
                pt_inner = pb[idx(msg[pos])]
                ct_inner = pb[idx(ct[pos])]
                by_state[key][pt_inner] = ct_inner

    # Complete involutions
    complete = {}
    for key, partial in by_state.items():
        # Add inverse mappings
        to_add = {}
        for k, v in list(partial.items()):
            if v not in partial:
                to_add[v] = k
        partial.update(to_add)

        if len(partial) == 26:
            perm = [partial[i] for i in range(N)]
            complete[key] = perm

    return complete

def find_conjugators(M1, M2):
    """
    Find all permutations D such that M2 = D @ M1 @ D^(-1).
    For involutions with the same cycle structure, there may be multiple.
    """
    # Both M1 and M2 are involutions with 2 fixed points
    fixed1 = [i for i in range(N) if M1[i] == i]
    fixed2 = [i for i in range(N) if M2[i] == i]

    # Get the 2-cycles of each
    cycles1 = []
    seen = set()
    for i in range(N):
        if i not in seen and M1[i] != i:
            cycles1.append((i, M1[i]))
            seen.add(i)
            seen.add(M1[i])

    cycles2 = []
    seen = set()
    for i in range(N):
        if i not in seen and M2[i] != i:
            cycles2.append((i, M2[i]))
            seen.add(i)
            seen.add(M2[i])

    # For D to conjugate M1 to M2:
    # - D must map fixed1 to fixed2 (2 choices)
    # - D must map each cycle of M1 to a cycle of M2 (12! ways to match cycles)
    # - For each cycle, D can map (a,b) to (c,d) or (d,c) (2^12 choices)

    # Total: 2 * 12! * 2^12 = way too many to enumerate

    # Instead, let's use a single valid D
    # Map fixed1[0] -> fixed2[0], fixed1[1] -> fixed2[1]
    # Map cycles in order

    D = [None] * N
    D[fixed1[0]] = fixed2[0]
    D[fixed1[1]] = fixed2[1]

    for i in range(len(cycles1)):
        a1, b1 = cycles1[i]
        a2, b2 = cycles2[i]
        D[a1] = a2
        D[b1] = b2

    return D

def rotor_at_pos(rotor_base, p, x):
    """Forward pass: R(p)(x)"""
    entry = (x + p) % N
    exit_val = rotor_base[entry]
    return (exit_val - p) % N

def check_rotor_consistency(rotor_base, group_data):
    """
    Check if a rotor candidate is consistent with the observed permutations.
    group_data: list of (r1_pos, permutation) pairs with same R2, R3
    """
    rotor_inv = compute_inverse(rotor_base)

    # Compute Inner from first permutation
    r1_pos0, perm0 = group_data[0]

    # Inner(y) = perm0(R1(r1_pos0)^(-1)(y)) when applied after R1
    # Actually: perm0(x) = R1(r1_pos0)^(-1)(Inner(R1(r1_pos0)(x)))
    # So: Inner(R1(r1_pos0)(x)) = R1(r1_pos0)(perm0(x))
    # Thus: Inner = R1(r1_pos0) @ perm0 @ R1(r1_pos0)^(-1)

    # Compute R1(r1_pos0) as a permutation
    R1_perm = [rotor_at_pos(rotor_base, r1_pos0, x) for x in range(N)]
    R1_perm_inv = compute_inverse(R1_perm)

    # Inner = R1_perm @ perm0 @ R1_perm_inv
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

    # Check other positions
    for r1_pos, perm in group_data[1:]:
        R1_p = [rotor_at_pos(rotor_base, r1_pos, x) for x in range(N)]
        R1_p_inv = compute_inverse(R1_p)

        # Expected perm = R1_p_inv @ Inner @ R1_p
        expected = compose(R1_p_inv, compose(Inner, R1_p))

        if expected != perm:
            return False

    return True

def group_by_inner_state(complete_perms):
    """Group permutations by (order, r2_pos, r3_pos)"""
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, positions = key
        r1_pos, r2_pos, r3_pos = positions
        group_key = (order, r2_pos, r3_pos)
        groups[group_key].append((r1_pos, perm))

    return groups

def search_rotor(groups, rotor_name, max_attempts=100000):
    """
    Search for a rotor wiring by random sampling.
    """
    # Get groups where this rotor is first
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name}

    if not relevant_groups:
        print(f"No groups with {rotor_name} as first rotor")
        return None

    print(f"Found {len(relevant_groups)} groups with {rotor_name} as first rotor")

    best_rotor = None
    best_score = 0

    import random

    for attempt in range(max_attempts):
        # Generate random rotor
        rotor = list(range(N))
        random.shuffle(rotor)

        # Check consistency with all groups
        score = 0
        for group_key, group_data in relevant_groups.items():
            if len(group_data) >= 2 and check_rotor_consistency(rotor, group_data):
                score += 1

        if score > best_score:
            best_score = score
            best_rotor = rotor[:]
            print(f"Attempt {attempt}: score {score}/{len(relevant_groups)}")

        if score == len(relevant_groups):
            print(f"Found consistent rotor at attempt {attempt}!")
            return rotor

    return best_rotor

def main():
    print("=== Loading Data ===")
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    print("\n=== Grouping by Inner State ===")
    groups = group_by_inner_state(complete_perms)

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        first_rotor = order[0]
        positions = [d[0] for d in group_data]
        print(f"{first_rotor} first, R2@{chr_idx(r2)}, R3@{chr_idx(r3)}: {len(group_data)} perms at R1 positions {sorted(chr_idx(p) for p in positions)}")

    print("\n=== Searching for Rotors ===")
    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n--- Searching for Rotor {rotor_name} ---")
        result = search_rotor(groups, rotor_name, max_attempts=10000)
        if result:
            print(f"Best {rotor_name}: {''.join(chr_idx(r) for r in result)}")

if __name__ == "__main__":
    main()
