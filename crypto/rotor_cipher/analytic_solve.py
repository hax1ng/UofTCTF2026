#!/usr/bin/env python3
"""
Analytical solver using direct derivation from complete permutations.

APPROACH:
=========
We have complete permutations M at various states.
For a group with same Inner (same R2, R3), at positions p and q:

    M_p = R1(p)^{-1} @ Inner @ R1(p)
    M_q = R1(q)^{-1} @ Inner @ R1(q)

So: M_q @ R1(q)^{-1} = R1(q)^{-1} @ Inner
    R1(q) @ M_q = Inner @ R1(q)

And: R1(p) @ M_p = Inner @ R1(p)

Therefore:
    R1(p) @ M_p @ R1(p)^{-1} = Inner = R1(q) @ M_q @ R1(q)^{-1}

This means:
    R1(q)^{-1} @ R1(p) @ M_p @ R1(p)^{-1} @ R1(q) = M_q

Let D = R1(q)^{-1} @ R1(p). Then:
    D @ M_p @ D^{-1} = M_q

D is the "conjugator" that transforms M_p into M_q.

KEY INSIGHT:
===========
Given two involutions M_p and M_q with the same cycle structure,
finding D such that D @ M_p @ D^{-1} = M_q is a MATCHING problem:
- D must map fixed points of M_p to fixed points of M_q
- D must map each 2-cycle of M_p to a 2-cycle of M_q

Since each has 2 fixed points and 12 two-cycles:
- 2 ways to match fixed points
- 12! ways to match cycles
- 2^12 ways to orient each cycle

Total: 2 * 12! * 2^12 conjugators

But! D = R1(q)^{-1} @ R1(p) has a special form.
For rotor R1 at positions p and q:
    R1(p)(x) = (R1[(x+p) % N] - p) % N
    R1(q)(x) = (R1[(x+q) % N] - q) % N

The key constraint: D(x) = R1(q)^{-1}(R1(p)(x))

For consecutive positions (q = p+1):
    D is NOT arbitrary - it has structure from the rotor!

Actually, let's compute D for a general rotor:
    D(x) = R1(p+1)^{-1}(R1(p)(x))

Let y = R1(p)(x) = (R1[(x+p) % N] - p) % N
Then D(x) = R1(p+1)^{-1}(y)

We need to find z such that R1(p+1)(z) = y
    (R1[(z+p+1) % N] - (p+1)) % N = y
    R1[(z+p+1) % N] = (y + p + 1) % N

So D(x) = z where R1[(z+p+1) % N] = (y + p + 1) % N

This is getting complex. Let me try a different approach.

DIRECT APPROACH:
===============
Use the fact that we have MANY constraints. With 6000 data points
and only 4*26 = 104 unknowns, the system is massively overdetermined.

Let's use a meet-in-the-middle approach:
1. For each possible reflector (with 2 fixed points), compute Inner at one state
2. Check if this Inner is consistent with observations

The reflector has:
- 2 fixed points: C(26,2) = 325 choices
- 12 pairs from remaining 24: 24!/(12! * 2^12) = 316,234,143,225 ways

Too many for brute force. But wait - we can use the Inner constraint.

Actually, let's use a clever trick:
From the complete permutation M at state (order, p1, p2, p3):
    M = R1(p1)^{-1} @ R2(p2)^{-1} @ R3(p3)^{-1} @ Ref @ R3(p3) @ R2(p2) @ R1(p1)

If we had R1 and R2, we could compute:
    M' = R2(p2) @ R1(p1) @ M @ R1(p1)^{-1} @ R2(p2)^{-1}
       = R3(p3)^{-1} @ Ref @ R3(p3)

Then: Ref = R3(p3) @ M' @ R3(p3)^{-1}

But we don't have the rotors yet.

NEW IDEA - Cycle Product Constraint:
====================================
For M_p and M_q in same group (consecutive positions), we have:
    D @ M_p @ D^{-1} = M_q

where D = R1(q)^{-1} @ R1(p)

The product M_q @ M_p^{-1} = D @ M_p @ D^{-1} @ M_p^{-1}
                           = D @ M_p @ D^{-1} @ M_p  (since M_p is involution)

So M_q @ M_p tells us about D and M_p.

Let's compute this product for observed permutations and see what structure emerges.
"""

import string
import re
from collections import defaultdict, Counter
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

def get_cycle_type(perm):
    """Get cycle structure as sorted tuple of cycle lengths."""
    seen = set()
    cycles = []
    for i in range(N):
        if i in seen:
            continue
        cycle_len = 0
        j = i
        while j not in seen:
            seen.add(j)
            j = perm[j]
            cycle_len += 1
        cycles.append(cycle_len)
    return tuple(sorted(cycles, reverse=True))

def get_cycles(perm):
    """Get all cycles as lists."""
    seen = set()
    cycles = []
    for i in range(N):
        if i in seen:
            continue
        cycle = []
        j = i
        while j not in seen:
            seen.add(j)
            cycle.append(j)
            j = perm[j]
        cycles.append(cycle)
    return cycles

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

def analyze_products(groups, complete_perms):
    """
    Analyze products M_q @ M_p for consecutive positions in each group.

    For D = R1(q)^{-1} @ R1(p), we have:
        M_q = D @ M_p @ D^{-1}
        M_q @ M_p = D @ M_p @ D^{-1} @ M_p

    The cycle structure of M_q @ M_p gives info about D.
    """
    print("\n=== Product Analysis ===")

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        first_rotor = order[0]

        if len(group_data) < 2:
            continue

        print(f"\n{order}, R2@{chr_idx(r2)}, R3@{chr_idx(r3)} ({first_rotor} first):")

        # Find consecutive pairs
        positions = {d[0]: d[1] for d in group_data}
        pos_list = sorted(positions.keys())

        for i in range(len(pos_list) - 1):
            p = pos_list[i]
            q = pos_list[i + 1]

            if (q - p) % N != 1:
                continue

            M_p = positions[p]
            M_q = positions[q]

            # Product M_q @ M_p
            product_perm = compose(M_q, M_p)
            cycle_type = get_cycle_type(product_perm)

            print(f"  {chr_idx(p)} -> {chr_idx(q)}: product cycle type = {cycle_type}")

            # The cycle structure tells us about D
            # If M_p is an involution and M_q = D @ M_p @ D^{-1},
            # then M_q @ M_p = D @ M_p @ D^{-1} @ M_p

def find_conjugators(M_p, M_q):
    """
    Find all permutations D such that D @ M_p @ D^{-1} = M_q.

    Both are involutions with 2 fixed points.
    """
    fixed_p = [i for i in range(N) if M_p[i] == i]
    fixed_q = [i for i in range(N) if M_q[i] == i]

    # Get 2-cycles
    cycles_p = []
    seen = set()
    for i in range(N):
        if i not in seen and M_p[i] != i:
            cycles_p.append((i, M_p[i]))
            seen.add(i)
            seen.add(M_p[i])

    cycles_q = []
    seen = set()
    for i in range(N):
        if i not in seen and M_q[i] != i:
            cycles_q.append((i, M_q[i]))
            seen.add(i)
            seen.add(M_q[i])

    # D maps fixed_p to fixed_q (2 choices)
    # D maps each cycle of M_p to a cycle of M_q
    # Within each cycle mapping, D can preserve or swap endpoints

    # This gives 2 * (12!) * (2^12) possible D values
    # But we only need to enumerate a representative sample

    conjugators = []

    # For small sample, just try one matching
    D = [None] * N

    # Map fixed points
    D[fixed_p[0]] = fixed_q[0]
    D[fixed_p[1]] = fixed_q[1]

    # Map cycles in order (just one of many possibilities)
    for i, (a_p, b_p) in enumerate(cycles_p):
        a_q, b_q = cycles_q[i]
        D[a_p] = a_q
        D[b_p] = b_q

    conjugators.append(D)

    return conjugators

def analyze_conjugators(groups, complete_perms):
    """
    For consecutive positions, find the conjugator D and analyze its structure.
    """
    print("\n=== Conjugator Analysis ===")

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        first_rotor = order[0]

        if len(group_data) < 2:
            continue

        print(f"\n{order}, R2@{chr_idx(r2)}, R3@{chr_idx(r3)} ({first_rotor} first):")

        positions = {d[0]: d[1] for d in group_data}
        pos_list = sorted(positions.keys())

        for i in range(len(pos_list) - 1):
            p = pos_list[i]
            q = pos_list[i + 1]

            if (q - p) % N != 1:
                continue

            M_p = positions[p]
            M_q = positions[q]

            # Find a conjugator
            Ds = find_conjugators(M_p, M_q)
            D = Ds[0]

            # Verify
            computed_Mq = compose(D, compose(M_p, compute_inverse(D)))
            match = (computed_Mq == M_q)

            print(f"  {chr_idx(p)} -> {chr_idx(q)}: conjugator D = {''.join(chr_idx(d) for d in D)}, verified: {match}")

            # D = R1(q)^{-1} @ R1(p) tells us about R1
            # D(x) = R1(q)^{-1}(R1(p)(x))
            # So R1(p)(x) = R1(q)(D(x))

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

def try_all_rotor_mappings(groups, complete_perms, rotor_name, sample_size=100000):
    """
    Try to find the rotor by enumerating possible conjugator structures.

    Key insight: For consecutive positions p, p+1, the conjugator D
    should have a specific form related to the rotor.

    D(x) = R1(p+1)^{-1}(R1(p)(x))

    Given D, we can try to recover R1.
    """
    print(f"\n=== Trying to recover rotor {rotor_name} ===")

    relevant_groups = [(k, v) for k, v in groups.items()
                       if k[0][0] == rotor_name and len(v) >= 2]

    if not relevant_groups:
        return None

    # Get consecutive pairs
    consecutive_pairs = []
    for group_key, group_data in relevant_groups:
        positions = {d[0]: d[1] for d in group_data}
        pos_list = sorted(positions.keys())

        for i in range(len(pos_list) - 1):
            p = pos_list[i]
            q = pos_list[i + 1]
            if (q - p) % N == 1:
                consecutive_pairs.append((p, positions[p], q, positions[q]))

    print(f"Found {len(consecutive_pairs)} consecutive pairs")

    if not consecutive_pairs:
        return None

    # For each pair, try to find D and derive R1 constraints
    for p, M_p, q, M_q in consecutive_pairs:
        print(f"\nPair {chr_idx(p)} -> {chr_idx(q)}:")

        # D @ M_p @ D^{-1} = M_q
        # We need to find D

        # One approach: enumerate D mappings that satisfy the constraint
        # Then check if D is consistent with a rotor structure

        # The rotor constraint is:
        # D(x) = R1(q)^{-1}(R1(p)(x))
        # which means: R1(p)(x) = R1(q)(D(x))

        # For a valid rotor R1:
        # R1(p)(x) = (R1[(x+p) % N] - p) % N
        # R1(q)(D(x)) = (R1[(D(x)+q) % N] - q) % N

        # So: R1[(x+p) % N] = (R1[(D(x)+q) % N] - q + p) % N

        # This gives us relationships between R1 values at different positions

        pass

    return None

def solve_with_sample_permutation():
    """
    Use the sample encryption data which has known order [X,Y,Z]
    and we observe 35 character positions.

    At each position, X steps while Y and Z stay fixed.
    This gives us 35 different M permutations, all sharing the same Inner.
    """
    print("\n=== Using Sample Data to Constrain X ===")

    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start = idx('O')  # 14
    y_pos = idx('J')    # 9
    z_pos = idx('B')    # 1

    # Collect data by X position
    by_x = defaultdict(dict)
    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]
        by_x[x_pos][pt_inner] = ct_inner

    # Complete involutions
    for x_pos in by_x:
        perm = by_x[x_pos]
        to_add = {}
        for k, v in list(perm.items()):
            if v not in perm:
                to_add[v] = k
        perm.update(to_add)

    print(f"Sample gives us data at {len(by_x)} X positions")

    # Check completeness
    complete_x = []
    for x_pos in sorted(by_x.keys()):
        if len(by_x[x_pos]) == 26:
            complete_x.append(x_pos)
            print(f"  X@{chr_idx(x_pos)}: complete permutation")
        else:
            print(f"  X@{chr_idx(x_pos)}: {len(by_x[x_pos])}/26")

    # Now we have several complete permutations M at different X positions
    # All share the same Inner (Y@J, Z@B fixed)

    return by_x, complete_x

def full_solve():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)

    # Analyze products
    analyze_products(groups, complete_perms)

    # Analyze conjugators
    analyze_conjugators(groups, complete_perms)

    # Try sample-based approach
    by_x, complete_x = solve_with_sample_permutation()

    # For complete_x positions, find conjugators between consecutive pairs
    print("\n=== Conjugators from Sample ===")
    for i in range(len(complete_x) - 1):
        p = complete_x[i]
        q = complete_x[i + 1]

        if (q - p) % N != 1:
            continue

        M_p = [by_x[p][j] for j in range(N)]
        M_q = [by_x[q][j] for j in range(N)]

        # Find conjugator
        Ds = find_conjugators(M_p, M_q)
        D = Ds[0]

        # Verify
        computed_Mq = compose(D, compose(M_p, compute_inverse(D)))
        match = (computed_Mq == M_q)

        print(f"X@{chr_idx(p)} -> X@{chr_idx(q)}: D verified: {match}")

        if match:
            # D = RX(q)^{-1} @ RX(p)
            # From this, derive constraints on RX
            print(f"  D = {''.join(chr_idx(d) for d in D)}")

if __name__ == "__main__":
    full_solve()
