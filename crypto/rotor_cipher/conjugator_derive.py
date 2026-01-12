#!/usr/bin/env python3
"""
Derive rotors from conjugator constraints.

KEY RELATIONSHIP:
================
For consecutive positions p and p+1, the conjugator D satisfies:
    D = R1(p+1)^{-1} @ R1(p)

This means:
    R1(p+1)(D(x)) = R1(p)(x)

In terms of the rotor wiring R1:
    R1(p)(x) = (R1[(x+p) % N] - p) % N
    R1(p+1)(y) = (R1[(y+p+1) % N] - (p+1)) % N

So: R1(p+1)(D(x)) = R1(p)(x)
    (R1[(D(x)+p+1) % N] - (p+1)) % N = (R1[(x+p) % N] - p) % N

Therefore:
    R1[(D(x)+p+1) % N] = R1[(x+p) % N] + 1 (mod N)

Let:
    a = (x + p) % N
    b = (D(x) + p + 1) % N

Then: R1[b] = R1[a] + 1 (mod N)

This gives us direct constraints on the rotor wiring!

For each x from 0 to 25:
    R1[(D(x)+p+1) % N] - R1[(x+p) % N] = 1 (mod N)

With multiple (p, D) pairs, we get a system of linear difference constraints
on the rotor wiring values.
"""

import string
import re
from collections import defaultdict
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

def find_conjugator(M_p, M_q):
    """Find ONE conjugator D such that D @ M_p @ D^{-1} = M_q."""
    fixed_p = [i for i in range(N) if M_p[i] == i]
    fixed_q = [i for i in range(N) if M_q[i] == i]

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

    D = [None] * N
    D[fixed_p[0]] = fixed_q[0]
    D[fixed_p[1]] = fixed_q[1]

    for i, (a_p, b_p) in enumerate(cycles_p):
        a_q, b_q = cycles_q[i]
        D[a_p] = a_q
        D[b_p] = b_q

    return D

def collect_conjugator_constraints(groups, complete_perms):
    """
    Collect all (p, D) pairs from consecutive positions.

    Returns dict: rotor_name -> list of (p, D) pairs
    """
    constraints_by_rotor = {'X': [], 'Y': [], 'Z': []}

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        first_rotor = order[0]

        positions = {d[0]: d[1] for d in group_data}
        pos_list = sorted(positions.keys())

        for i in range(len(pos_list) - 1):
            p = pos_list[i]
            q = pos_list[i + 1]

            if (q - p) % N != 1:
                continue

            M_p = positions[p]
            M_q = positions[q]

            D = find_conjugator(M_p, M_q)

            # Verify
            computed_Mq = compose(D, compose(M_p, compute_inverse(D)))
            if computed_Mq == M_q:
                constraints_by_rotor[first_rotor].append((p, D))

    return constraints_by_rotor

def derive_rotor_from_conjugators(conjugator_pairs, rotor_name):
    """
    Given (p, D) pairs, derive the rotor wiring.

    Constraint: For each x, R1[(D(x)+p+1) % N] = R1[(x+p) % N] + 1 (mod N)

    This gives us difference equations on R1 values.
    """
    print(f"\n=== Deriving Rotor {rotor_name} from {len(conjugator_pairs)} conjugator pairs ===")

    if not conjugator_pairs:
        return None

    # Build a graph where nodes are rotor positions (0-25)
    # and edges represent the difference constraint R1[b] = R1[a] + 1
    # Edge (a, b) means R1[b] - R1[a] = 1 (mod 26)

    edges = []  # (a, b) means R1[b] = R1[a] + 1

    for p, D in conjugator_pairs:
        for x in range(N):
            a = (x + p) % N
            b = (D[x] + p + 1) % N
            edges.append((a, b))

    print(f"  Collected {len(edges)} difference constraints")

    # Count edge occurrences
    from collections import Counter
    edge_counts = Counter(edges)

    # These constraints form a graph. If consistent, we can derive R1 values
    # by following chains: if R1[a] = v, then R1[b] = v+1, etc.

    # Build adjacency
    forward = defaultdict(set)  # forward[a] = set of b where R1[b] = R1[a] + 1
    backward = defaultdict(set)  # backward[b] = set of a where R1[b] = R1[a] + 1

    for a, b in edges:
        forward[a].add(b)
        backward[b].add(a)

    print(f"  Forward adjacency sizes: {[len(forward[i]) for i in range(N)]}")

    # Check consistency: for each node, forward neighbors should be consistent
    # If R1[a] = v, then all forward[a] should have the same R1 value = v+1

    # Try to solve by propagation
    # Pick a starting node and assign R1[0] = 0
    # Then propagate

    def solve_from_start(start_node, start_val):
        R1 = [None] * N
        R1[start_node] = start_val

        queue = [start_node]
        visited = {start_node}

        while queue:
            curr = queue.pop(0)
            curr_val = R1[curr]

            # Forward: R1[b] = R1[curr] + 1
            for b in forward[curr]:
                expected = (curr_val + 1) % N
                if R1[b] is None:
                    R1[b] = expected
                    if b not in visited:
                        visited.add(b)
                        queue.append(b)
                elif R1[b] != expected:
                    return None  # Inconsistency

            # Backward: R1[curr] = R1[a] + 1, so R1[a] = R1[curr] - 1
            for a in backward[curr]:
                expected = (curr_val - 1) % N
                if R1[a] is None:
                    R1[a] = expected
                    if a not in visited:
                        visited.add(a)
                        queue.append(a)
                elif R1[a] != expected:
                    return None  # Inconsistency

        return R1

    # Try starting from node 0 with value 0
    R1 = solve_from_start(0, 0)

    if R1 is None:
        print("  Initial propagation failed - constraints are inconsistent")
        return None

    # Check if complete
    filled = sum(1 for v in R1 if v is not None)
    print(f"  After propagation: {filled}/26 values filled")

    if filled < 26:
        # The graph might be disconnected
        # Try different starting values
        for start in range(N):
            if R1[start] is not None:
                continue
            for v in range(N):
                if v in [R1[i] for i in range(N) if R1[i] is not None]:
                    continue
                # Try extending from this node
                temp_R1 = R1[:]
                temp_R1[start] = v

                queue = [start]
                visited = set(i for i in range(N) if R1[i] is not None)
                visited.add(start)

                valid = True
                while queue and valid:
                    curr = queue.pop(0)
                    curr_val = temp_R1[curr]

                    for b in forward[curr]:
                        expected = (curr_val + 1) % N
                        if temp_R1[b] is None:
                            temp_R1[b] = expected
                            if b not in visited:
                                visited.add(b)
                                queue.append(b)
                        elif temp_R1[b] != expected:
                            valid = False
                            break

                    if valid:
                        for a in backward[curr]:
                            expected = (curr_val - 1) % N
                            if temp_R1[a] is None:
                                temp_R1[a] = expected
                                if a not in visited:
                                    visited.add(a)
                                    queue.append(a)
                            elif temp_R1[a] != expected:
                                valid = False
                                break

                if valid:
                    R1 = temp_R1
                    filled = sum(1 for v in R1 if v is not None)
                    break

            if filled == 26:
                break

    print(f"  Final: {sum(1 for v in R1 if v is not None)}/26 values filled")

    if None in R1:
        print("  Could not fill all values")
        # Fill remaining with unused values
        used = set(v for v in R1 if v is not None)
        unused = [v for v in range(N) if v not in used]
        for i in range(N):
            if R1[i] is None:
                R1[i] = unused.pop(0)

    # Check if it's a valid permutation
    if len(set(R1)) != N:
        print("  WARNING: Not a valid permutation")
        return None

    print(f"  Derived rotor: {''.join(chr_idx(r) for r in R1)}")

    return R1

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

def verify_conjugator_constraints(rotor, conjugator_pairs):
    """Verify that rotor satisfies all conjugator constraints."""
    for p, D in conjugator_pairs:
        for x in range(N):
            a = (x + p) % N
            b = (D[x] + p + 1) % N
            if (rotor[b] - rotor[a]) % N != 1:
                return False
    return True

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

    print("\n=== Collecting Conjugator Constraints ===")
    conjugator_pairs = collect_conjugator_constraints(groups, complete_perms)
    for name, pairs in conjugator_pairs.items():
        print(f"  Rotor {name}: {len(pairs)} conjugator pairs")

    # Derive each rotor
    rotors = {}
    for name in ['X', 'Y', 'Z']:
        rotor = derive_rotor_from_conjugators(conjugator_pairs[name], name)
        if rotor:
            # Verify
            valid = verify_conjugator_constraints(rotor, conjugator_pairs[name])
            print(f"  Verification: {valid}")
            if valid:
                rotors[name] = rotor

    if len(rotors) == 3:
        RX, RY, RZ = rotors['X'], rotors['Y'], rotors['Z']
        print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

        Ref, count = solve_reflector(RX, RY, RZ, complete_perms)
        print(f"\nReflector matches: {count}/{len(complete_perms)}")

        if Ref and count == len(complete_perms):
            matches = verify_solution(RX, RY, RZ, Ref, complete_perms)
            print(f"Full verification: {matches}/{len(complete_perms)}")

            if matches == len(complete_perms):
                print("\n" + "="*50)
                print("SOLUTION FOUND!")
                print("="*50)

                fixed = [chr_idx(i) for i in range(N) if Ref[i] == i]
                print(f"Reflector fixed points: {fixed}")

                flag = format_flag(RX, RY, RZ, Ref)
                print(f"\nFLAG: {flag}")
                return flag
    else:
        print(f"\nOnly found {len(rotors)} rotors")

    return None

if __name__ == "__main__":
    full_solve()
