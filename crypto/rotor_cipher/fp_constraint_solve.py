#!/usr/bin/env python3
"""
Fixed-point constraint solver.

KEY INSIGHT:
===========
For permutation M at state (order, p1, p2, p3):
    M(x) = R1_inv(p1) @ Inner @ R1(p1) @ x

where Inner = R2_inv(p2) @ R3_inv(p3) @ Ref @ R3(p3) @ R2(p2)

The fixed points satisfy: if M(f) = f, then Inner(R1(p1)(f)) = R1(p1)(f)

Since Inner is an involution with exactly 2 fixed points {f_inner1, f_inner2},
for each position p1, the fixed points of M, say {fp1, fp2}, satisfy:
    R1(p1)(fp1) in {f_inner1, f_inner2}
    R1(p1)(fp2) in {f_inner1, f_inner2}

This means: R1(p1)({fp1, fp2}) = {f_inner1, f_inner2}

For different positions in the same group, the sets of M's fixed points differ,
but they ALL map to the SAME pair {f_inner1, f_inner2} under R1!

CONSTRAINT FORMULATION:
======================
For each group G with positions {p1, p2, ...} and corresponding M fixed points {fp1_set, fp2_set, ...}:
    There exists a pair (f1, f2) such that for all i:
        R1(pi)(fpi_set) = {f1, f2}

This is a powerful constraint because it links multiple R1 positions together.
"""

import string
import re
from collections import defaultdict
from itertools import permutations, combinations, product
import random
from typing import List, Tuple, Dict, Set, Optional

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

    x_start = idx('O')
    y_pos = idx('J')
    z_pos = idx('B')

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, y_pos, z_pos))
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]
        by_state[key][pt_inner] = ct_inner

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

    complete = {}
    for key, partial in by_state.items():
        to_add = {}
        for k, v in list(partial.items()):
            if v not in partial:
                to_add[v] = k
        partial.update(to_add)

        if len(partial) == 26:
            perm = [partial[i] for i in range(N)]
            complete[key] = perm

    return complete

def get_transpositions(perm):
    pairs = []
    fixed = []
    seen = set()
    for i in range(N):
        if i in seen:
            continue
        j = perm[i]
        if i == j:
            fixed.append(i)
        else:
            pairs.append((min(i, j), max(i, j)))
            seen.add(j)
        seen.add(i)
    return pairs, fixed

def group_by_inner_state(complete_perms):
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1_pos, r2_pos, r3_pos) = key
        group_key = (order, r2_pos, r3_pos)
        groups[group_key].append((r1_pos, perm))

    for k in groups:
        groups[k].sort(key=lambda x: x[0])

    return groups

def rotor_at_pos(rotor, p, x):
    """R(p)(x) = (rotor[(x+p) % N] - p) % N"""
    entry = (x + p) % N
    return (rotor[entry] - p) % N

def get_R1_perm(rotor, p):
    return [rotor_at_pos(rotor, p, x) for x in range(N)]

def extract_fp_constraints(groups, complete_perms):
    """
    Extract fixed-point constraints for each rotor.

    For a group G with rotor R as first:
    - At each position p, M has fixed points fp_set
    - All fp_sets must map to the SAME inner fixed points under R(p)
    """
    constraints_by_rotor = {'X': [], 'Y': [], 'Z': []}

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        first_rotor = order[0]

        if len(group_data) < 2:
            continue

        # Collect (position, fixed_point_set) pairs
        fp_data = []
        for r1_pos, perm in group_data:
            _, fixed = get_transpositions(perm)
            fp_data.append((r1_pos, frozenset(fixed)))

        constraints_by_rotor[first_rotor].append({
            'group_key': group_key,
            'fp_data': fp_data
        })

    return constraints_by_rotor

def check_fp_constraint(rotor, constraint):
    """
    Check if rotor satisfies the fixed-point constraint.

    For all (pos, fp_set) in constraint, R(pos)(fp_set) must be the same.
    """
    fp_data = constraint['fp_data']

    if len(fp_data) < 2:
        return True

    # Compute R(pos)(fp_set) for first entry
    pos0, fp_set0 = fp_data[0]
    R0 = get_R1_perm(rotor, pos0)
    target = frozenset(R0[f] for f in fp_set0)

    # Check all others
    for pos, fp_set in fp_data[1:]:
        R_p = get_R1_perm(rotor, pos)
        mapped = frozenset(R_p[f] for f in fp_set)
        if mapped != target:
            return False

    return True

def count_fp_satisfaction(rotor, constraints):
    """Count how many constraints are satisfied."""
    return sum(1 for c in constraints if check_fp_constraint(rotor, c))

def search_rotor_fp(constraints, rotor_name, max_iter=2000000):
    """
    Search for rotor using fixed-point constraints.
    """
    print(f"\n=== Searching for Rotor {rotor_name} using FP constraints ===")
    print(f"Number of constraints: {len(constraints)}")

    if not constraints:
        return None

    best_rotor = None
    best_score = -1

    # Start with random
    rotor = list(range(N))
    random.shuffle(rotor)
    current_score = count_fp_satisfaction(rotor, constraints)

    for iteration in range(max_iter):
        # Mutate
        new_rotor = rotor[:]
        i, j = random.sample(range(N), 2)
        new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]

        new_score = count_fp_satisfaction(new_rotor, constraints)

        # Accept if better or equal (for exploration)
        if new_score >= current_score:
            rotor = new_rotor
            current_score = new_score

            if current_score > best_score:
                best_score = current_score
                best_rotor = rotor[:]
                print(f"  Iter {iteration}: score {current_score}/{len(constraints)}")

                if current_score == len(constraints):
                    print(f"  FOUND at iteration {iteration}!")
                    return rotor

        # Random restart periodically
        if iteration > 0 and iteration % 50000 == 0:
            if current_score < len(constraints):
                rotor = list(range(N))
                random.shuffle(rotor)
                current_score = count_fp_satisfaction(rotor, constraints)

    return best_rotor

def check_inner_consistency(rotor, group_data):
    """Check if rotor gives consistent Inner across group."""
    if len(group_data) < 2:
        return True

    r1_pos0, perm0 = group_data[0]
    R1_0 = get_R1_perm(rotor, r1_pos0)
    R1_0_inv = compute_inverse(R1_0)
    inner = compose(R1_0, compose(perm0, R1_0_inv))

    for r1_pos, perm in group_data[1:]:
        R1_p = get_R1_perm(rotor, r1_pos)
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(inner, R1_p))

        if expected != perm:
            return False

    return True

def count_inner_consistency(rotor, groups, rotor_name):
    """Count groups with consistent Inner."""
    relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2]
    return sum(1 for _, gd in relevant if check_inner_consistency(rotor, gd)), len(relevant)

def rotor_inv_at_pos(rotor, rotor_inv, p, x):
    entry = (x + p) % N
    return (rotor_inv[entry] - p) % N

def encrypt_inner(x, rotors, rotor_invs, ref, order, positions):
    y = x
    for i, name in enumerate(order):
        y = rotor_at_pos(rotors[name], positions[i], y)
    y = ref[y]
    for i in range(len(order) - 1, -1, -1):
        name = order[i]
        y = rotor_inv_at_pos(rotors[name], rotor_invs[name], positions[i], y)
    return y

def verify_solution(RX, RY, RZ, Ref, complete_perms):
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {name: compute_inverse(r) for name, r in rotors.items()}

    matches = 0
    for key, expected_perm in complete_perms.items():
        order, positions = key
        actual_perm = [encrypt_inner(x, rotors, rotor_invs, Ref, order, positions)
                       for x in range(N)]
        if actual_perm == expected_perm:
            matches += 1

    return matches

def solve_reflector(RX, RY, RZ, complete_perms):
    """Derive reflector from rotors and permutations."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    ref_candidates = defaultdict(int)

    for key, perm in complete_perms.items():
        order, positions = key
        p1, p2, p3 = positions

        R1 = get_R1_perm(rotors[order[0]], p1)
        R2 = get_R1_perm(rotors[order[1]], p2)
        R3 = get_R1_perm(rotors[order[2]], p3)

        R1_inv = compute_inverse(R1)
        R2_inv = compute_inverse(R2)
        R3_inv = compute_inverse(R3)

        ref = compose(R3, compose(R2, compose(R1, compose(perm,
              compose(R1_inv, compose(R2_inv, R3_inv))))))

        is_invol = all(ref[ref[i]] == i for i in range(N))
        _, fixed = get_transpositions(ref)

        if is_invol and len(fixed) == 2:
            ref_candidates[tuple(ref)] += 1

    if ref_candidates:
        best_ref, count = max(ref_candidates.items(), key=lambda x: x[1])
        return list(best_ref), count

    return None, 0

def simultaneous_search(groups, complete_perms, fp_constraints, max_iter=1000000):
    """
    Simultaneously search for all three rotors.

    Use a simulated annealing approach where we:
    1. Mutate one random rotor
    2. Check total consistency score
    3. Accept/reject based on temperature
    """
    print("\n=== Simultaneous Search for All Rotors ===")

    # Initialize
    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)

    def total_score(rx, ry, rz):
        # FP constraint satisfaction
        fp_score = 0
        for name, constraints in fp_constraints.items():
            rotor = {'X': rx, 'Y': ry, 'Z': rz}[name]
            fp_score += count_fp_satisfaction(rotor, constraints)

        # Inner consistency
        inner_score = 0
        for name in ['X', 'Y', 'Z']:
            rotor = {'X': rx, 'Y': ry, 'Z': rz}[name]
            ic, total = count_inner_consistency(rotor, groups, name)
            inner_score += ic

        return fp_score + inner_score * 10  # Weight inner consistency higher

    current_score = total_score(RX, RY, RZ)
    best_score = current_score
    best = (RX[:], RY[:], RZ[:])

    temperature = 5.0
    cooling = 0.99999

    for iteration in range(max_iter):
        # Pick random rotor to mutate
        which = random.randint(0, 2)
        if which == 0:
            new_rx, new_ry, new_rz = RX[:], RY, RZ
            i, j = random.sample(range(N), 2)
            new_rx[i], new_rx[j] = new_rx[j], new_rx[i]
        elif which == 1:
            new_rx, new_ry, new_rz = RX, RY[:], RZ
            i, j = random.sample(range(N), 2)
            new_ry[i], new_ry[j] = new_ry[j], new_ry[i]
        else:
            new_rx, new_ry, new_rz = RX, RY, RZ[:]
            i, j = random.sample(range(N), 2)
            new_rz[i], new_rz[j] = new_rz[j], new_rz[i]

        new_score = total_score(new_rx, new_ry, new_rz)

        # Accept?
        if new_score > current_score or random.random() < temperature:
            RX, RY, RZ = new_rx, new_ry, new_rz
            current_score = new_score

            if current_score > best_score:
                best_score = current_score
                best = (RX[:], RY[:], RZ[:])
                print(f"  Iter {iteration}: score {current_score}")

        temperature *= cooling

        if iteration % 100000 == 0:
            print(f"  Iter {iteration}: current={current_score}, best={best_score}, temp={temperature:.6f}")

            # Check if we might have a solution
            if best_score > 20:
                rx, ry, rz = best
                ref, count = solve_reflector(rx, ry, rz, complete_perms)
                if ref and count == len(complete_perms):
                    print(f"  Found valid reflector!")
                    return rx, ry, rz, ref

    return best[0], best[1], best[2], None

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

    ref_str = "_".join("".join(p) for p in pairs)
    return f"uoftctf{{{x_str}_{y_str}_{z_str}_{ref_str}}}"

def full_solve():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)
    print(f"Found {len(groups)} groups")

    print("\n=== Extracting Fixed-Point Constraints ===")
    fp_constraints = extract_fp_constraints(groups, complete_perms)
    for name, cs in fp_constraints.items():
        print(f"  Rotor {name}: {len(cs)} constraints")

    # Try simultaneous search
    RX, RY, RZ, Ref = simultaneous_search(groups, complete_perms, fp_constraints, max_iter=500000)

    if Ref:
        print("\n=== Verifying ===")
        matches = verify_solution(RX, RY, RZ, Ref, complete_perms)
        print(f"Verified: {matches}/{len(complete_perms)}")

        if matches == len(complete_perms):
            print("\n" + "="*50)
            print("SOLUTION FOUND!")
            print("="*50)
            flag = format_flag(RX, RY, RZ, Ref)
            print(f"\nFLAG: {flag}")
            return flag

    # Try individual searches
    print("\n=== Individual Rotor Search ===")
    RX = search_rotor_fp(fp_constraints['X'], 'X', max_iter=500000)
    RY = search_rotor_fp(fp_constraints['Y'], 'Y', max_iter=500000)
    RZ = search_rotor_fp(fp_constraints['Z'], 'Z', max_iter=500000)

    if RX and RY and RZ:
        print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

        # Check inner consistency
        for name in ['X', 'Y', 'Z']:
            rotor = {'X': RX, 'Y': RY, 'Z': RZ}[name]
            ic, total = count_inner_consistency(rotor, groups, name)
            print(f"  {name} inner consistency: {ic}/{total}")

        Ref, count = solve_reflector(RX, RY, RZ, complete_perms)
        print(f"Reflector matches: {count}/{len(complete_perms)}")

        if Ref and count == len(complete_perms):
            matches = verify_solution(RX, RY, RZ, Ref, complete_perms)
            if matches == len(complete_perms):
                flag = format_flag(RX, RY, RZ, Ref)
                print(f"\nFLAG: {flag}")
                return flag

    return None

if __name__ == "__main__":
    random.seed(42)
    full_solve()
