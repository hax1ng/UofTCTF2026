#!/usr/bin/env python3
"""
Enhanced solver focusing on the most constrained groups.
"""

import string
import numpy as np
from collections import defaultdict
import re
from itertools import combinations, permutations, product

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)
def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm): inv[p] = i
    return inv
def compose(p1, p2): return [p1[p2[i]] for i in range(N)]

def parse_log(filename):
    with open(filename, 'r') as f:
        content = f.read()
    sample_pt = re.search(r'Sample Plaintext: ([A-Z]+)', content).group(1)
    sample_ct = re.search(r'Sample Ciphertext: ([A-Z]+)', content).group(1)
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
    return sample_pt, sample_ct, days

def build_complete_perms(days, sample_pt, sample_ct):
    by_state = defaultdict(dict)
    # Sample
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]
    # Days
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                positions = ((idx(setting[0]) + 1 + pos) % N, idx(setting[1]), idx(setting[2]))
                key = (order, positions)
                by_state[key][pb[idx(msg[pos])]] = pb[idx(ct[pos])]
    # Complete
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
    return (rotor_base[(x + pos) % N] - pos) % N

def solve_rotor_from_constraints(group_data):
    """Find (F1, F2, constraints) that work."""
    candidates = []
    for F1, F2 in combinations(range(N), 2):
        constraints = {}
        valid = True
        for r1_pos, perm, (f1, f2) in group_data:
            idx1, idx2 = (f1 + r1_pos) % N, (f2 + r1_pos) % N
            val1_a, val2_a = (F1 + r1_pos) % N, (F2 + r1_pos) % N
            val1_b, val2_b = (F2 + r1_pos) % N, (F1 + r1_pos) % N

            ok_a = (idx1 not in constraints or constraints[idx1] == val1_a) and \
                   (idx2 not in constraints or constraints[idx2] == val2_a) and idx1 != idx2
            ok_b = (idx1 not in constraints or constraints[idx1] == val1_b) and \
                   (idx2 not in constraints or constraints[idx2] == val2_b)

            if not ok_a and not ok_b:
                valid = False
                break
            if ok_a:
                constraints[idx1], constraints[idx2] = val1_a, val2_a
            else:
                constraints[idx1], constraints[idx2] = val1_b, val2_b

        if valid and len(set(constraints.values())) == len(constraints):
            candidates.append((F1, F2, dict(constraints)))
    return candidates

def check_rotor_full(rotor_base, group_data):
    """Full consistency check."""
    rotor_inv = compute_inverse(rotor_base)
    r1_pos0, perm0, _ = group_data[0]
    R1_perm = [rotor_forward(rotor_base, x, r1_pos0) for x in range(N)]
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

    for r1_pos, perm, _ in group_data[1:]:
        R1_p = [rotor_forward(rotor_base, x, r1_pos) for x in range(N)]
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        if expected != perm:
            return False, None
    return True, Inner

def extend_constraints(constraints, group_data):
    """Try to extend partial constraints to full permutation."""
    rotor_base = [None] * N
    for i, j in constraints.items():
        rotor_base[i] = j

    used = set(constraints.values())
    remaining = [i for i in range(N) if i not in used]
    empty = [i for i in range(N) if rotor_base[i] is None]

    if len(remaining) != len(empty):
        return None

    # Use backtracking with constraint checking
    def backtrack(idx):
        if idx == len(empty):
            ok, Inner = check_rotor_full(rotor_base, group_data)
            if ok:
                return rotor_base[:], Inner
            return None

        for val in remaining:
            if rotor_base[empty[idx]] is None:  # Not assigned yet
                rotor_base[empty[idx]] = val
                remaining.remove(val)

                # Early pruning: check if current partial is consistent
                result = backtrack(idx + 1)
                if result:
                    return result

                remaining.append(val)
                rotor_base[empty[idx]] = None

        return None

    return backtrack(0)

def verify_solution(RX, RY, RZ, Ref, days, sample_pt, sample_ct):
    """Verify a complete solution."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {n: compute_inverse(r) for n, r in rotors.items()}

    def encrypt(x, order, positions):
        y = x
        for i, name in enumerate(order):
            y = rotor_forward(rotors[name], y, positions[i])
        y = Ref[y]
        for i in range(len(order) - 1, -1, -1):
            name = order[i]
            y = (rotor_invs[name][(y + positions[i]) % N] - positions[i]) % N
        return y

    # Check sample
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        pt, ct = pb[idx(sample_pt[i])], pb[idx(sample_ct[i])]
        if encrypt(pt, ['X', 'Y', 'Z'], [x_pos, idx('J'), idx('B')]) != ct:
            return False
    return True

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)
    groups = group_by_inner_state(complete_perms)

    print(f"Found {len(complete_perms)} complete perms in {len(groups)} groups\n")

    # Find the most constrained groups (fewest candidates)
    rotor_candidates = {'X': [], 'Y': [], 'Z': []}

    for group_key, group_data in sorted(groups.items()):
        order, r2, r3 = group_key
        first_rotor = order[0]
        candidates = solve_rotor_from_constraints(group_data)

        if len(candidates) <= 10 and len(candidates) > 0:
            print(f"{first_rotor} @ R2={chr_idx(r2)}, R3={chr_idx(r3)}: {len(candidates)} candidates, {len(group_data)} perms")

            for F1, F2, constraints in candidates:
                print(f"  F1={chr_idx(F1)}, F2={chr_idx(F2)}: {len(constraints)} constraints")

                # Try to extend
                if len(constraints) >= 6:
                    result = extend_constraints(constraints, group_data)
                    if result:
                        rotor, Inner = result
                        print(f"    ROTOR: {''.join(chr_idx(r) for r in rotor)}")
                        print(f"    Inner fixed: {get_fixed_points(Inner)}")
                        rotor_candidates[first_rotor].append((rotor, Inner, constraints))

    # Try to combine rotors
    print("\n=== Combining rotors ===")
    for name, candidates in rotor_candidates.items():
        if candidates:
            print(f"{name}: {len(candidates)} candidates")
            for rotor, Inner, _ in candidates:
                print(f"  {''.join(chr_idx(r) for r in rotor)}")

if __name__ == "__main__":
    main()
