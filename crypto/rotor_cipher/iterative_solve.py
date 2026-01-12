#!/usr/bin/env python3
"""
Iterative solver: Start with one group's constraints, find candidates,
then filter by other groups.

The key insight: Within a group, if we have positions p1 and p2, then:
M_p2 = D @ M_p1 @ D^{-1}
where D is the "shift" conjugator determined by the rotor.

For adjacent positions (p2 = p1 + 1):
D(x) = R1^{-1}(p1)(R1(p1+1)(x))
     = R1^{-1}(p1)((R1[(x + p1 + 1) % N] - p1 - 1) % N)

Since R1(p)(x) = (R[(x+p)%N] - p) % N and R1^{-1}(p)(y) = (R_inv[(y+p)%N] - p) % N

The constraint D @ M_p1 = M_p2 @ D gives us equations on the rotor.
"""

import string
import re
from collections import defaultdict
from itertools import permutations, product
import random
from typing import List, Dict, Tuple, Optional, Set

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
    """Get 2-cycles of an involution."""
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
    """Verify that rotor gives consistent Inner across the group."""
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

def derive_rotor_from_pair(p1, M1, p2, M2):
    """
    Given two adjacent positions and their permutations, derive rotor constraints.

    M2 = D @ M1 @ D^{-1} where D is determined by the rotor.

    For adjacent positions (p2 = (p1+1) % N), the conjugator D is:
    D(x) = (R_inv[(R[(x + p1 + 1) % N] - 1 + p1) % N] - p1) % N

    This is complex. Instead, let's work with the fact that:
    For all x: M2(D(x)) = D(M1(x))

    This gives us: D = M2^{-1} @ D @ M1, which means D @ M1 = M2 @ D

    The conjugator D that transforms M1 to M2 can be found by:
    1. Both M1 and M2 are involutions with same cycle structure (2 fixed, 12 pairs)
    2. D must map fixed points of M1 to fixed points of M2
    3. D must map each 2-cycle of M1 to a 2-cycle of M2

    The number of such D is: 2 * 12! * 2^12 (huge)

    But we also have the constraint from the rotor structure:
    D(x) = R1^{-1}(p1)(R1(p1+1)(x))

    Let's work out what this means:
    R1(p)(x) = (R[(x+p) % N] - p) % N
    R1^{-1}(p)(y) = (R_inv[(y+p) % N] - p) % N

    So D(x) = (R_inv[(((R[(x+p1+1)%N] - p1 - 1) % N) + p1) % N] - p1) % N
            = (R_inv[(R[(x+p1+1)%N] - 1) % N] - p1) % N

    Let's denote a = (x + p1 + 1) % N, so x = (a - p1 - 1) % N
    Then R[a] = some value v, and D(x) = (R_inv[(v-1) % N] - p1) % N

    This constrains D strongly!
    """
    # First check if p2 = (p1 + 1) % N
    if (p2 - p1) % N != 1:
        return []

    # Get structure of both permutations
    fixed1 = get_fixed_points(M1)
    fixed2 = get_fixed_points(M2)
    cycles1 = get_cycles(M1)
    cycles2 = get_cycles(M2)

    if len(fixed1) != 2 or len(fixed2) != 2:
        return []
    if len(cycles1) != 12 or len(cycles2) != 12:
        return []

    # The key insight: D(x) = (R_inv[(R[(x+p1+1)%N] - 1) % N] - p1) % N
    # This means there's a specific relationship: if we know R, we know D
    # Conversely, if we find valid D, we can derive constraints on R

    # Let's enumerate valid conjugators and check which ones have the right structure
    candidates = []

    # Enumerate fixed point mappings (2 options)
    for fp_map in [(0, 1), (1, 0)]:
        # Try some cycle matchings
        # Full enumeration is 12! which is too large, so we sample

        for _ in range(1000):  # Random sampling
            # Random cycle permutation
            cycle_perm = list(range(12))
            random.shuffle(cycle_perm)

            # Random orientation for each cycle
            orientations = [random.randint(0, 1) for _ in range(12)]

            # Build D
            D = [None] * N
            D[fixed1[0]] = fixed2[fp_map[0]]
            D[fixed1[1]] = fixed2[fp_map[1]]

            for i, (a1, b1) in enumerate(cycles1):
                a2, b2 = cycles2[cycle_perm[i]]
                if orientations[i]:
                    D[a1], D[b1] = b2, a2
                else:
                    D[a1], D[b1] = a2, b2

            # Verify D is a valid conjugator
            D_inv = compute_inverse(D)
            computed_M2 = compose(D, compose(M1, D_inv))

            if computed_M2 == M2:
                # Found a valid conjugator!
                # Now check if it has the rotor structure
                # D(x) = (R_inv[(R[(x+p1+1)%N] - 1) % N] - p1) % N

                # This means: for each x, R_inv[(R[(x+p1+1)%N] - 1) % N] = (D(x) + p1) % N
                # Let a = (x + p1 + 1) % N, let b = (D(x) + p1) % N
                # Then R_inv[(R[a] - 1) % N] = b
                # Equivalently: R[a] = (R[b] + 1) % N

                # This gives us constraints: R[b] = R[a] - 1 (mod N)

                constraints = []
                for x in range(N):
                    a = (x + p1 + 1) % N
                    b = (D[x] + p1) % N
                    # R[a] - R[b] = 1 (mod N)
                    constraints.append((a, b, 1))  # R[a] = R[b] + 1

                candidates.append((D, constraints))

    return candidates

def build_rotor_from_constraints(all_constraints):
    """
    Build a rotor from constraints of form R[a] = R[b] + delta (mod N).

    Create a graph where edges are (a, b, delta).
    R[a] - R[b] = delta (mod N)

    Start with R[0] = 0 and propagate.
    """
    # Build graph
    from collections import deque

    edges = defaultdict(list)
    for a, b, delta in all_constraints:
        edges[a].append((b, -delta))  # R[b] = R[a] - delta
        edges[b].append((a, delta))   # R[a] = R[b] + delta

    R = [None] * N
    R[0] = 0

    queue = deque([0])
    visited = {0}

    while queue:
        curr = queue.popleft()
        for neighbor, diff in edges[curr]:
            expected = (R[curr] + diff) % N
            if R[neighbor] is None:
                R[neighbor] = expected
                if neighbor not in visited:
                    visited.add(neighbor)
                    queue.append(neighbor)
            elif R[neighbor] != expected:
                return None  # Contradiction

    # Check if complete
    if None in R:
        return None  # Incomplete

    # Check if valid permutation
    if len(set(R)) != N:
        return None

    return R

def solve_rotor_for_group(group_data):
    """
    Try to find a rotor that satisfies all constraints from a group.
    """
    pos_list = sorted([p for p, _ in group_data])
    pos_to_perm = {p: perm for p, perm in group_data}

    # Find adjacent pairs
    adjacent_pairs = []
    for i in range(len(pos_list) - 1):
        p1, p2 = pos_list[i], pos_list[i + 1]
        if (p2 - p1) % N == 1:
            adjacent_pairs.append((p1, p2))

    # Also check wrap-around
    if len(pos_list) > 1 and (pos_list[0] + N - pos_list[-1]) % N == 1:
        adjacent_pairs.append((pos_list[-1], pos_list[0]))

    if len(adjacent_pairs) < 2:
        return []

    print(f"    Found {len(adjacent_pairs)} adjacent pairs")

    # Use first pair to generate candidates
    p1, p2 = adjacent_pairs[0]
    M1, M2 = pos_to_perm[p1], pos_to_perm[p2]

    candidates = derive_rotor_from_pair(p1, M1, p2, M2)
    print(f"    Generated {len(candidates)} candidates from first pair")

    # Filter by other pairs
    valid_rotors = []

    for D, constraints in candidates:
        R = build_rotor_from_constraints(constraints)
        if R is None:
            continue

        # Verify against all positions in the group
        if verify_rotor_with_group(R, group_data):
            valid_rotors.append(R)

    return valid_rotors

def solve_all_rotors(groups):
    """Solve for all rotors."""
    results = {}

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n=== Solving for Rotor {rotor_name} ===")

        relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 3]
        print(f"Found {len(relevant)} relevant groups")

        for group_key, group_data in relevant:
            print(f"  Trying group {group_key}")
            valid = solve_rotor_for_group(group_data)

            if valid:
                print(f"  Found {len(valid)} valid rotor(s)!")
                for R in valid[:3]:
                    print(f"    {''.join(chr_idx(r) for r in R)}")

                # Verify against other groups
                for R in valid:
                    all_match = True
                    for other_key, other_data in relevant:
                        if other_key != group_key:
                            if not verify_rotor_with_group(R, other_data):
                                all_match = False
                                break

                    if all_match:
                        print(f"  Rotor matches ALL groups!")
                        results[rotor_name] = R
                        break

                if rotor_name in results:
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
    random.seed(42)
    main()
