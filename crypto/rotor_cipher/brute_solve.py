#!/usr/bin/env python3
"""
Brute force solver with smart pruning.

KEY IDEA:
========
With 57 complete permutations, we have extremely strong constraints.
A candidate (RX, RY, RZ, Ref) must satisfy ALL of them.

The search space:
- 3 rotors: 26!^3 = too large
- Reflector with 2 fixed points: C(26,2) * 24!/(12! * 2^12) = still large

But we can use MEET IN THE MIDDLE:
1. For a fixed Ref candidate, compute the "Inner" at various R2, R3 states
2. Check if the observed M permutations are consistent

Actually, let's use a different approach:
Use the complete permutations to BUILD the solution incrementally.

For one permutation M at state (order, p1, p2, p3):
    M = R1(p1)^{-1} @ R2(p2)^{-1} @ R3(p3)^{-1} @ Ref @ R3(p3) @ R2(p2) @ R1(p1)

If we FIX some values of one rotor, we can derive constraints on others.

INCREMENTAL APPROACH:
====================
1. Start with M at state where only R1 varies (same R2, R3)
2. Use the conjugacy relationship to constrain R1
3. Once R1 is found, use it to constrain R2
4. Continue until all are determined

The key insight: ITERATE through ALL possible conjugators for ONE pair,
and for each, check if it leads to a consistent solution.
"""

import string
import re
from collections import defaultdict
from itertools import permutations, combinations
import random
from typing import List, Dict, Set, Tuple, Optional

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

def rotor_at_pos(rotor, p, x):
    return (rotor[(x + p) % N] - p) % N

def get_R_perm(rotor, p):
    return [rotor_at_pos(rotor, p, x) for x in range(N)]

def rotor_inv_at_pos(rotor, rotor_inv, p, x):
    return (rotor_inv[(x + p) % N] - p) % N

def encrypt_inner(x, rotors, rotor_invs, ref, order, positions):
    y = x
    for i, name in enumerate(order):
        y = rotor_at_pos(rotors[name], positions[i], y)
    y = ref[y]
    for i in range(len(order) - 1, -1, -1):
        y = rotor_inv_at_pos(rotors[order[i]], rotor_invs[order[i]], positions[i], y)
    return y

def verify_full(RX, RY, RZ, Ref, complete_perms):
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {n: compute_inverse(r) for n, r in rotors.items()}
    return sum(1 for key, expected in complete_perms.items()
               if [encrypt_inner(x, rotors, rotor_invs, Ref, key[0], key[1]) for x in range(N)] == expected)

def solve_ref_from_one_perm(RX, RY, RZ, order, positions, M):
    """Derive Ref from one complete permutation."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    p1, p2, p3 = positions

    R1 = get_R_perm(rotors[order[0]], p1)
    R2 = get_R_perm(rotors[order[1]], p2)
    R3 = get_R_perm(rotors[order[2]], p3)

    R1_inv = compute_inverse(R1)
    R2_inv = compute_inverse(R2)
    R3_inv = compute_inverse(R3)

    # Ref = R3 @ R2 @ R1 @ M @ R1_inv @ R2_inv @ R3_inv
    ref = compose(R3, compose(R2, compose(R1, compose(M, compose(R1_inv, compose(R2_inv, R3_inv))))))

    # Check validity
    is_invol = all(ref[ref[i]] == i for i in range(N))
    fixed = [i for i in range(N) if ref[i] == i]

    if is_invol and len(fixed) == 2:
        return ref
    return None

def extract_inner(R1, p, M):
    """Extract Inner from M given R1 at position p."""
    R1_perm = get_R_perm(R1, p)
    R1_inv = compute_inverse(R1_perm)
    return compose(R1_perm, compose(M, R1_inv))

def check_inner_consistency(R1, group_data):
    """Check if R1 gives consistent Inner across a group."""
    if len(group_data) < 2:
        return True, None

    r1_pos0, perm0 = group_data[0]
    inner = extract_inner(R1, r1_pos0, perm0)

    for r1_pos, perm in group_data[1:]:
        inner_check = extract_inner(R1, r1_pos, perm)
        if inner_check != inner:
            return False, None

    return True, inner

def format_flag(RX, RY, RZ, Ref):
    x_str = ''.join(chr_idx(r) for r in RX)
    y_str = ''.join(chr_idx(r) for r in RY)
    z_str = ''.join(chr_idx(r) for r in RZ)

    pairs = []
    seen = set()
    for i in range(N):
        if i not in seen and Ref[i] != i:
            j = Ref[i]
            pairs.append((chr_idx(min(i,j)), chr_idx(max(i,j))))
            seen.add(i)
            seen.add(j)
    pairs.sort()

    return f"uoftctf{{{x_str}_{y_str}_{z_str}_{'_'.join(''.join(p) for p in pairs)}}}"

def exhaustive_rotor_search(groups, complete_perms, rotor_name, other_rotors=None, max_iter=10000000):
    """
    Exhaustively search for rotor by checking inner consistency.
    """
    print(f"\n=== Exhaustive search for rotor {rotor_name} ===")

    relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2]
    print(f"  Using {len(relevant)} groups")

    if not relevant:
        return None

    best_rotor = None
    best_score = 0

    for iteration in range(max_iter):
        # Generate random rotor
        rotor = list(range(N))
        random.shuffle(rotor)

        # Check inner consistency
        score = sum(1 for _, gd in relevant if check_inner_consistency(rotor, gd)[0])

        if score > best_score:
            best_score = score
            best_rotor = rotor[:]
            print(f"  Iter {iteration}: score {score}/{len(relevant)}")

            if score == len(relevant):
                print(f"  FOUND at iteration {iteration}!")

                # Verify with other rotors if available
                if other_rotors:
                    RX = other_rotors.get('X', rotor if rotor_name == 'X' else None)
                    RY = other_rotors.get('Y', rotor if rotor_name == 'Y' else None)
                    RZ = other_rotors.get('Z', rotor if rotor_name == 'Z' else None)

                    if RX and RY and RZ:
                        # Try to derive Ref
                        for key, M in complete_perms.items():
                            Ref = solve_ref_from_one_perm(RX, RY, RZ, key[0], key[1], M)
                            if Ref:
                                matches = verify_full(RX, RY, RZ, Ref, complete_perms)
                                if matches == len(complete_perms):
                                    return rotor

                return rotor

        if iteration % 500000 == 0 and iteration > 0:
            print(f"  Iter {iteration}: best = {best_score}/{len(relevant)}")

    return best_rotor

def joint_search(groups, complete_perms, max_iter=5000000):
    """
    Search for all three rotors jointly.
    """
    print("\n=== Joint search for all rotors ===")

    # Get relevant groups for each rotor
    groups_by_rotor = {}
    for name in ['X', 'Y', 'Z']:
        groups_by_rotor[name] = [(k, v) for k, v in groups.items() if k[0][0] == name and len(v) >= 2]
        print(f"  {name}: {len(groups_by_rotor[name])} groups")

    best_score = 0
    best_solution = None

    for iteration in range(max_iter):
        # Generate random rotors
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)

        # Score based on inner consistency
        score = 0
        for name, R in [('X', RX), ('Y', RY), ('Z', RZ)]:
            for _, gd in groups_by_rotor[name]:
                if check_inner_consistency(R, gd)[0]:
                    score += 1

        if score > best_score:
            best_score = score
            best_solution = (RX[:], RY[:], RZ[:])
            print(f"  Iter {iteration}: score {score}")

            if score == sum(len(g) for g in groups_by_rotor.values()):
                print(f"  FOUND consistent rotors at iteration {iteration}!")

                # Try to derive Ref
                RX, RY, RZ = best_solution
                for key, M in complete_perms.items():
                    Ref = solve_ref_from_one_perm(RX, RY, RZ, key[0], key[1], M)
                    if Ref:
                        matches = verify_full(RX, RY, RZ, Ref, complete_perms)
                        if matches == len(complete_perms):
                            print(f"  Full solution verified!")
                            return RX, RY, RZ, Ref

        if iteration % 200000 == 0 and iteration > 0:
            print(f"  Iter {iteration}: best = {best_score}")

    return None

def main():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)

    # Try joint search
    result = joint_search(groups, complete_perms, max_iter=2000000)

    if result:
        RX, RY, RZ, Ref = result
        print("\n" + "="*50)
        print("SOLUTION FOUND!")
        print("="*50)
        print(f"RX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
        print(f"Ref fixed: {[chr_idx(i) for i in range(N) if Ref[i] == i]}")
        print(f"\nFLAG: {format_flag(RX, RY, RZ, Ref)}")

if __name__ == "__main__":
    random.seed(42)
    main()
