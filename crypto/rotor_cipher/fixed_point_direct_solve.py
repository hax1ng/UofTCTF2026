#!/usr/bin/env python3
"""
Direct solver using fixed point constraints.

KEY INSIGHT:
===========
At position p, the permutation M has fixed points {f1, f2}.
These satisfy: R1(p)(f1), R1(p)(f2) are the fixed points of Inner.

Since R1(p)(x) = (R1[(x+p) % N] - p) % N,
if f is a fixed point of M at position p, then R1[(f+p) % N] - p is a fixed point of Inner.

Let's denote Inner's fixed points as {F1, F2}.
Then for each fixed point f of M at position p:
    R1[(f+p) % N] = (F1 + p) % N  OR  R1[(f+p) % N] = (F2 + p) % N

This gives us direct constraints on R1 values!

For a group with multiple positions, all fixed point constraints must be consistent.
"""

import string
import re
from collections import defaultdict
from itertools import product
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

def get_fixed_points(perm):
    return [i for i in range(N) if perm[i] == i]

def extract_fp_constraints(group_data):
    """
    Extract fixed point constraints from a group.

    Returns list of (rotor_index, possible_values) tuples.
    rotor_index = (f + p) % N for fixed point f at position p
    possible_values = {(F1 + p) % N, (F2 + p) % N} for Inner's fixed points F1, F2

    We don't know F1, F2 yet, but across all positions, they must be consistent.
    """
    constraints = []

    for p, perm in group_data:
        fixed = get_fixed_points(perm)
        if len(fixed) != 2:
            continue

        f1, f2 = fixed

        # R1[(f1+p) % N] in {(F1+p) % N, (F2+p) % N} for some fixed F1, F2
        # R1[(f2+p) % N] in {(F1+p) % N, (F2+p) % N}

        # Actually, if f is a fixed point of M, then Inner(R1(p)(f)) = R1(p)(f)
        # So R1(p)(f) is a fixed point of Inner

        # For rotor R1 at position p: R1(p)(x) = (R1[(x+p) % N] - p) % N
        # If R1(p)(f) = F (a fixed point of Inner), then:
        # (R1[(f+p) % N] - p) % N = F
        # R1[(f+p) % N] = (F + p) % N

        constraints.append({
            'position': p,
            'fixed_points': fixed,
            'rotor_indices': [(f + p) % N for f in fixed]
        })

    return constraints

def solve_rotor_from_fp_constraints(constraints):
    """
    Given fixed point constraints, try to find a consistent rotor.

    Each constraint says: R1[idx1] and R1[idx2] map to (F1+p) % N and (F2+p) % N
    for some fixed pair (F1, F2).

    We need to find F1, F2 and R1 such that all constraints are satisfied.
    """
    if not constraints:
        return None

    # Try all possible values for Inner's fixed points
    for F1 in range(N):
        for F2 in range(F1+1, N):
            # Try to build R1
            R1 = [None] * N
            valid = True

            for c in constraints:
                p = c['position']
                f1, f2 = c['fixed_points']
                idx1 = (f1 + p) % N
                idx2 = (f2 + p) % N

                val1 = (F1 + p) % N
                val2 = (F2 + p) % N

                # R1[idx1] in {val1, val2} and R1[idx2] in {val1, val2}
                # And they must be different

                # Try assignment: R1[idx1] = val1, R1[idx2] = val2
                for assign in [(val1, val2), (val2, val1)]:
                    a1, a2 = assign
                    if R1[idx1] is None:
                        R1[idx1] = a1
                    elif R1[idx1] != a1:
                        continue  # Conflict

                    if R1[idx2] is None:
                        R1[idx2] = a2
                    elif R1[idx2] != a2:
                        continue  # Conflict

                    break
                else:
                    valid = False
                    break

            if valid:
                # Check if R1 can be completed to a permutation
                assigned = {v for v in R1 if v is not None}
                unassigned_idx = [i for i in range(N) if R1[i] is None]
                unassigned_val = [v for v in range(N) if v not in assigned]

                if len(unassigned_idx) == len(unassigned_val):
                    # Try all completions
                    from itertools import permutations
                    for completion in permutations(unassigned_val):
                        R1_complete = R1[:]
                        for i, v in zip(unassigned_idx, completion):
                            R1_complete[i] = v

                        # Verify it's a valid permutation
                        if len(set(R1_complete)) == N:
                            yield R1_complete, (F1, F2)

def verify_rotor_with_group(R1, group_data):
    """Verify that R1 gives consistent Inner across the group."""
    if len(group_data) < 2:
        return True

    def get_R_perm(rotor, p):
        return [(rotor[(x + p) % N] - p) % N for x in range(N)]

    r1_pos0, perm0 = group_data[0]
    R1_perm = get_R_perm(R1, r1_pos0)
    R1_inv = compute_inverse(R1_perm)
    inner = compose(R1_perm, compose(perm0, R1_inv))

    for r1_pos, perm in group_data[1:]:
        R1_p = get_R_perm(R1, r1_pos)
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(inner, R1_p))
        if expected != perm:
            return False

    return True

def solve_rotor_with_all_groups(groups, rotor_name):
    """Find rotor that satisfies ALL groups where it's first."""
    print(f"\n=== Solving for Rotor {rotor_name} ===")

    relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2]
    print(f"Found {len(relevant)} relevant groups")

    if not relevant:
        return None

    # Extract constraints from each group
    all_group_constraints = []
    for group_key, group_data in relevant:
        constraints = extract_fp_constraints(group_data)
        all_group_constraints.append((group_key, group_data, constraints))
        print(f"  Group {group_key}: {len(constraints)} position constraints")

    # For first group, generate candidate rotors
    if not all_group_constraints:
        return None

    first_key, first_data, first_constraints = all_group_constraints[0]
    print(f"\nGenerating candidates from first group...")

    candidates = []
    for R1, inner_fp in solve_rotor_from_fp_constraints(first_constraints):
        candidates.append((R1, inner_fp))
        if len(candidates) >= 1000:
            break

    print(f"Generated {len(candidates)} candidates")

    # Filter by other groups
    for R1, inner_fp in candidates:
        all_match = True
        for group_key, group_data, _ in all_group_constraints:
            if not verify_rotor_with_group(R1, group_data):
                all_match = False
                break

        if all_match:
            print(f"Found valid rotor: {''.join(chr_idx(r) for r in R1)}")
            print(f"  Inner fixed points: {[chr_idx(f) for f in inner_fp]}")
            return R1

    print("No valid rotor found")
    return None

def rotor_at_pos(rotor, p, x):
    return (rotor[(x + p) % N] - p) % N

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

def solve_reflector(RX, RY, RZ, complete_perms):
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    ref_candidates = defaultdict(int)

    def get_R_perm(rotor, p):
        return [(rotor[(x + p) % N] - p) % N for x in range(N)]

    for key, perm in complete_perms.items():
        order, positions = key
        p1, p2, p3 = positions

        R1 = get_R_perm(rotors[order[0]], p1)
        R2 = get_R_perm(rotors[order[1]], p2)
        R3 = get_R_perm(rotors[order[2]], p3)

        R1_inv = compute_inverse(R1)
        R2_inv = compute_inverse(R2)
        R3_inv = compute_inverse(R3)

        ref = compose(R3, compose(R2, compose(R1, compose(perm,
              compose(R1_inv, compose(R2_inv, R3_inv))))))

        is_invol = all(ref[ref[i]] == i for i in range(N))
        fixed = [i for i in range(N) if ref[i] == i]

        if is_invol and len(fixed) == 2:
            ref_candidates[tuple(ref)] += 1

    if ref_candidates:
        best_ref, count = max(ref_candidates.items(), key=lambda x: x[1])
        return list(best_ref), count

    return None, 0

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

def main():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)

    # Solve for each rotor
    rotors = {}
    for name in ['X', 'Y', 'Z']:
        R = solve_rotor_with_all_groups(groups, name)
        if R:
            rotors[name] = R

    if len(rotors) == 3:
        RX, RY, RZ = rotors['X'], rotors['Y'], rotors['Z']

        print("\n=== Solving for Reflector ===")
        Ref, count = solve_reflector(RX, RY, RZ, complete_perms)
        print(f"Reflector matches: {count}/{len(complete_perms)}")

        if Ref and count == len(complete_perms):
            print("\n=== Verifying Full Solution ===")
            matches = verify_full(RX, RY, RZ, Ref, complete_perms)
            print(f"Full verification: {matches}/{len(complete_perms)}")

            if matches == len(complete_perms):
                print("\n" + "="*50)
                print("SOLUTION FOUND!")
                print("="*50)
                print(f"RX: {''.join(chr_idx(r) for r in RX)}")
                print(f"RY: {''.join(chr_idx(r) for r in RY)}")
                print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
                print(f"\nFLAG: {format_flag(RX, RY, RZ, Ref)}")

if __name__ == "__main__":
    main()
