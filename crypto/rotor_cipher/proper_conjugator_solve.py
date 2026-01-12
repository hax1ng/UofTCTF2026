#!/usr/bin/env python3
"""
Find the CORRECT conjugator by enumerating possibilities.

The issue: There are MANY conjugators D such that D @ M_p @ D^{-1} = M_q.
We need to find the one that has the rotor structure.

KEY CONSTRAINT ON D:
===================
D = R1(p+1)^{-1} @ R1(p)

In terms of rotor wiring:
    D(x) = R1(p+1)^{-1}(R1(p)(x))

This means D is NOT arbitrary - it must be consistent with SOME rotor wiring.

For a rotor R, D has the form:
    D(x) = R(p+1)^{-1}(R(p)(x))

The key property: If we have MULTIPLE (p, D) pairs from the same rotor,
they must all be consistent with the same rotor wiring.

APPROACH:
========
1. For each pair of consecutive permutations, enumerate ALL possible conjugators
2. For each candidate D, check if it's consistent with D from other pairs
3. The correct D values will be consistent across all pairs

Enumerating conjugators:
- Fixed points: 2 choices (swap or not)
- Cycles: 12! matchings * 2^12 orientations = huge

Instead, let's use a different approach:
- Sample conjugators randomly
- Check cross-pair consistency

Actually, let's think about what "consistent" means:
For pairs (p1, D1) and (p2, D2) from the same rotor:
    D1 = R(p1+1)^{-1} @ R(p1)
    D2 = R(p2+1)^{-1} @ R(p2)

If p2 = p1 + 1, then:
    D2 = R(p1+2)^{-1} @ R(p1+1)
    D1 = R(p1+1)^{-1} @ R(p1)

So: D1 @ D2 = R(p1+1)^{-1} @ R(p1) @ R(p1+2)^{-1} @ R(p1+1)
            = R(p1+1)^{-1} @ R(p1) @ R(p1+2)^{-1} @ R(p1+1)

Hmm, this is getting complicated. Let me try a different approach.

PRACTICAL APPROACH:
==================
1. Use the fact that the CORRECT conjugator D has special structure
2. D = R(p+1)^{-1} @ R(p) means D is a "twisted permutation"
3. For consecutive pairs with correct D, the rotor constraints should be consistent

Let me enumerate conjugators more carefully and find consistent ones.
"""

import string
import re
from collections import defaultdict
from itertools import permutations, combinations, product
import random
from typing import List, Dict, Set, Tuple, Generator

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

def group_by_inner_state(complete_perms):
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1_pos, r2_pos, r3_pos) = key
        group_key = (order, r2_pos, r3_pos)
        groups[group_key].append((r1_pos, perm))

    for k in groups:
        groups[k].sort(key=lambda x: x[0])

    return groups

def enumerate_conjugators(M_p, M_q, max_count=1000):
    """
    Enumerate conjugators D such that D @ M_p @ D^{-1} = M_q.

    Both M_p and M_q are involutions with 2 fixed points.
    """
    fixed_p = [i for i in range(N) if M_p[i] == i]
    fixed_q = [i for i in range(N) if M_q[i] == i]

    # Get 2-cycles as sets
    cycles_p = []
    seen = set()
    for i in range(N):
        if i not in seen and M_p[i] != i:
            cycles_p.append({i, M_p[i]})
            seen.add(i)
            seen.add(M_p[i])

    cycles_q = []
    seen = set()
    for i in range(N):
        if i not in seen and M_q[i] != i:
            cycles_q.append({i, M_q[i]})
            seen.add(i)
            seen.add(M_q[i])

    # Convert to tuples for easier handling
    cycles_p = [tuple(sorted(c)) for c in cycles_p]
    cycles_q = [tuple(sorted(c)) for c in cycles_q]

    # Sample random conjugators
    count = 0
    while count < max_count:
        D = [None] * N

        # Random fixed point mapping
        fp_order = list(fixed_q)
        random.shuffle(fp_order)
        D[fixed_p[0]] = fp_order[0]
        D[fixed_p[1]] = fp_order[1]

        # Random cycle matching
        cycle_q_list = list(cycles_q)
        random.shuffle(cycle_q_list)

        for i, (a_p, b_p) in enumerate(cycles_p):
            a_q, b_q = cycle_q_list[i]
            # Random orientation
            if random.random() < 0.5:
                D[a_p] = a_q
                D[b_p] = b_q
            else:
                D[a_p] = b_q
                D[b_p] = a_q

        # Verify
        D_inv = compute_inverse(D)
        computed = compose(D, compose(M_p, D_inv))
        if computed == M_q:
            count += 1
            yield D

def rotor_constraints_from_D(p, D):
    """
    Extract rotor constraints from D at position p.

    D = R(p+1)^{-1} @ R(p) implies:
        R[(D(x)+p+1) % N] = R[(x+p) % N] + 1 (mod N)

    Returns list of (a, b) tuples meaning R[b] = R[a] + 1
    """
    constraints = []
    for x in range(N):
        a = (x + p) % N
        b = (D[x] + p + 1) % N
        constraints.append((a, b))
    return constraints

def check_constraint_consistency(constraint_sets):
    """
    Check if a set of constraints is consistent.

    Each constraint set is a list of (a, b) meaning R[b] = R[a] + 1

    Returns (is_consistent, partial_rotor)
    """
    # Build graph
    forward = defaultdict(set)
    for constraints in constraint_sets:
        for a, b in constraints:
            forward[a].add(b)

    # Try to derive values by propagation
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

    # Check if complete and valid permutation
    filled = sum(1 for v in R if v is not None)
    if filled == N:
        if len(set(R)) == N:
            return True, R

    return None, R  # Partial solution

def find_consistent_conjugators(groups, rotor_name, max_samples=50000):
    """
    Find conjugators that are mutually consistent for a rotor.
    """
    print(f"\n=== Finding consistent conjugators for rotor {rotor_name} ===")

    # Get all consecutive pairs for this rotor
    pairs = []
    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        if order[0] != rotor_name:
            continue

        positions = {d[0]: d[1] for d in group_data}
        pos_list = sorted(positions.keys())

        for i in range(len(pos_list) - 1):
            p = pos_list[i]
            q = pos_list[i + 1]
            if (q - p) % N == 1:
                pairs.append((p, positions[p], positions[q]))

    print(f"  Found {len(pairs)} consecutive pairs")

    if len(pairs) < 2:
        return None

    # For each pair, sample conjugators and check cross-consistency
    best_rotor = None
    best_filled = 0

    for sample in range(max_samples):
        # Sample one conjugator for each pair
        sampled_Ds = []
        for p, M_p, M_q in pairs:
            D_gen = enumerate_conjugators(M_p, M_q, max_count=1)
            D = next(D_gen, None)
            if D is None:
                break
            sampled_Ds.append((p, D))

        if len(sampled_Ds) != len(pairs):
            continue

        # Check consistency
        constraint_sets = [rotor_constraints_from_D(p, D) for p, D in sampled_Ds]
        consistent, R = check_constraint_consistency(constraint_sets)

        if consistent:
            print(f"  Sample {sample}: FOUND consistent rotor!")
            print(f"    R = {''.join(chr_idx(r) for r in R)}")
            return R

        if R is not None:
            filled = sum(1 for v in R if v is not None)
            if filled > best_filled:
                best_filled = filled
                if sample % 5000 == 0:
                    print(f"  Sample {sample}: best filled = {best_filled}")

    return None

def rotor_at_pos(rotor, p, x):
    entry = (x + p) % N
    return (rotor[entry] - p) % N

def get_R1_perm(rotor, p):
    return [rotor_at_pos(rotor, p, x) for x in range(N)]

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

    ref_str = "_".join("".join(p) for p in pairs)
    return f"uoftctf{{{x_str}_{y_str}_{z_str}_{ref_str}}}"

def full_solve():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)

    # Find consistent conjugators for each rotor
    rotors = {}
    for name in ['X', 'Y', 'Z']:
        R = find_consistent_conjugators(groups, name, max_samples=100000)
        if R:
            rotors[name] = R

    if len(rotors) == 3:
        RX, RY, RZ = rotors['X'], rotors['Y'], rotors['Z']

        Ref, count = solve_reflector(RX, RY, RZ, complete_perms)
        print(f"\nReflector matches: {count}/{len(complete_perms)}")

        if Ref and count == len(complete_perms):
            matches = verify_solution(RX, RY, RZ, Ref, complete_perms)
            print(f"Full verification: {matches}/{len(complete_perms)}")

            if matches == len(complete_perms):
                print("\n" + "="*50)
                print("SOLUTION FOUND!")
                print("="*50)

                flag = format_flag(RX, RY, RZ, Ref)
                print(f"\nFLAG: {flag}")
                return flag

    return None

if __name__ == "__main__":
    random.seed(12345)
    full_solve()
