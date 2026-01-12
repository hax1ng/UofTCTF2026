#!/usr/bin/env python3
"""
Multi-pair solver: Use constraints from MULTIPLE adjacent pairs simultaneously.

Key insight: The rotor determines ALL conjugators in a group.
Given the rotor R, the conjugator from position p to p+1 is:
D_p(x) = R^{-1}(p)(R(p+1)(x))

For a valid rotor:
- D_p must transform M_p to M_{p+1} for ALL adjacent pairs
- The D_p's are all related through R

Strategy:
1. For each pair, enumerate all valid conjugators (cycle matchings)
2. Find a combination that's consistent with a single rotor
"""

import string
import re
from collections import defaultdict
from itertools import permutations, product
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

def get_cycles(perm):
    cycles = []
    seen = set()
    for i in range(N):
        if i in seen:
            continue
        j = perm[i]
        if i != j:
            cycles.append((min(i, j), max(i, j)))
            seen.add(j)
        seen.add(i)
    return cycles

def verify_rotor_with_group(rotor, group_data):
    if len(group_data) < 2:
        return True

    def get_R_perm(r, p):
        return [(r[(x + p) % N] - p) % N for x in range(N)]

    r1_pos0, perm0 = group_data[0]
    R_perm = get_R_perm(rotor, r1_pos0)
    R_inv = compute_inverse(R_perm)
    inner = compose(R_perm, compose(perm0, R_inv))

    for r1_pos, perm in group_data[1:]:
        R_p = get_R_perm(rotor, r1_pos)
        R_p_inv = compute_inverse(R_p)
        expected = compose(R_p_inv, compose(inner, R_p))
        if expected != perm:
            return False

    return True

def conjugator_to_rotor_constraints(D, p1):
    """
    Convert a conjugator D at position p1 to rotor constraints.

    D(x) = R^{-1}(p1)(R(p1+1)(x))

    Let p2 = p1 + 1. For each x:
    Let a = (x + p2) % N
    Let v = D[x], w = (v + p1) % N
    Then: R[w] = (R[a] - 1) % N
    => R[a] - R[w] = 1 (mod 26)
    """
    p2 = (p1 + 1) % N
    constraints = []
    for x in range(N):
        a = (x + p2) % N
        w = (D[x] + p1) % N
        constraints.append((a, w))  # R[a] = R[w] + 1
    return constraints

def find_rotor_from_constraints(all_constraints):
    """
    Try to find a rotor satisfying all constraints.

    Each constraint (a, w) means R[a] = R[w] + 1 (mod 26).
    """
    from collections import deque

    # Build difference graph
    edges = defaultdict(list)
    for a, w in all_constraints:
        edges[w].append((a, 1))  # R[a] = R[w] + 1
        edges[a].append((w, -1))  # R[w] = R[a] - 1

    # Try each starting value
    for start_val in range(N):
        R = [None] * N
        R[0] = start_val

        queue = deque([0])
        visited = {0}
        contradiction = False

        while queue and not contradiction:
            curr = queue.popleft()
            for neighbor, diff in edges[curr]:
                expected = (R[curr] + diff) % N
                if R[neighbor] is None:
                    R[neighbor] = expected
                    if neighbor not in visited:
                        visited.add(neighbor)
                        queue.append(neighbor)
                elif R[neighbor] != expected:
                    contradiction = True
                    break

        if not contradiction and None not in R:
            if len(set(R)) == N:  # Valid permutation
                return R

    return None

def enumerate_valid_conjugators(M1, M2, sample_limit=100):
    """Enumerate valid conjugators that transform M1 to M2."""
    fixed1 = get_fixed_points(M1)
    fixed2 = get_fixed_points(M2)
    cycles1 = get_cycles(M1)
    cycles2 = get_cycles(M2)

    if len(fixed1) != 2 or len(fixed2) != 2:
        return []
    if len(cycles1) != 12 or len(cycles2) != 12:
        return []

    valid = []

    for fp_map in [(0, 1), (1, 0)]:
        for cycle_perm in permutations(range(12)):
            for orient_bits in range(2**12):
                D = [None] * N
                D[fixed1[0]] = fixed2[fp_map[0]]
                D[fixed1[1]] = fixed2[fp_map[1]]

                for i, (a1, b1) in enumerate(cycles1):
                    a2, b2 = cycles2[cycle_perm[i]]
                    if orient_bits & (1 << i):
                        D[a1], D[b1] = b2, a2
                    else:
                        D[a1], D[b1] = a2, b2

                D_inv = compute_inverse(D)
                computed = compose(D, compose(M1, D_inv))

                if computed == M2:
                    valid.append(D)

                if len(valid) >= sample_limit:
                    return valid

    return valid

def solve_with_multiple_pairs(group_data):
    """
    Use multiple adjacent pairs to find the rotor.
    """
    pos_to_perm = {p: perm for p, perm in group_data}
    pos_list = sorted(pos_to_perm.keys())

    # Find all adjacent pairs
    pairs = []
    for i in range(len(pos_list)):
        p1 = pos_list[i]
        p2 = (p1 + 1) % N
        if p2 in pos_to_perm:
            pairs.append((p1, p2, pos_to_perm[p1], pos_to_perm[p2]))

    if len(pairs) < 2:
        return None

    print(f"  Found {len(pairs)} adjacent pairs")

    # For each pair, enumerate valid conjugators
    conjugators_per_pair = []
    for p1, p2, M1, M2 in pairs:
        conjs = enumerate_valid_conjugators(M1, M2, sample_limit=50)
        print(f"    Pair {chr_idx(p1)}->{chr_idx(p2)}: {len(conjs)} conjugators")
        conjugators_per_pair.append((p1, conjs))

    if any(len(c) == 0 for _, c in conjugators_per_pair):
        print("  Some pairs have no valid conjugators")
        return None

    # Try combinations of conjugators from first two pairs
    p1_0, conjs_0 = conjugators_per_pair[0]
    p1_1, conjs_1 = conjugators_per_pair[1]

    print(f"  Trying {len(conjs_0)} x {len(conjs_1)} combinations...")

    for D0 in conjs_0:
        c0 = conjugator_to_rotor_constraints(D0, p1_0)

        for D1 in conjs_1:
            c1 = conjugator_to_rotor_constraints(D1, p1_1)

            # Combine constraints
            all_c = c0 + c1
            R = find_rotor_from_constraints(all_c)

            if R is not None:
                # Verify against all pairs
                if verify_rotor_with_group(R, group_data):
                    return R

    return None

def solve_all_rotors(groups):
    results = {}

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n=== Solving for Rotor {rotor_name} ===")

        relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 3]
        print(f"Found {len(relevant)} relevant groups")

        for group_key, group_data in relevant:
            print(f"\n  Trying group {group_key}")
            R = solve_with_multiple_pairs(group_data)

            if R is not None:
                print(f"  SUCCESS! Found rotor: {''.join(chr_idx(r) for r in R)}")

                # Verify against other groups
                all_match = True
                for other_key, other_data in relevant:
                    if other_key != group_key:
                        if not verify_rotor_with_group(R, other_data):
                            all_match = False
                            print(f"  But fails on group {other_key}")
                            break

                if all_match:
                    print(f"  Matches ALL groups!")
                    results[rotor_name] = R
                    break

    return results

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

    rotors = solve_all_rotors(groups)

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
    else:
        print(f"\nOnly found {len(rotors)} rotors")

if __name__ == "__main__":
    main()
