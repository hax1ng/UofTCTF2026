#!/usr/bin/env python3
"""
Debug the conjugator approach.
"""

import string
import re
from collections import defaultdict
from itertools import permutations
import random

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

def debug_conjugator_analysis(group_data):
    """Debug conjugator structure between adjacent positions."""
    print("\n=== Debug Conjugator Analysis ===")

    pos_to_perm = {p: perm for p, perm in group_data}
    pos_list = sorted(pos_to_perm.keys())

    print(f"Positions: {[chr_idx(p) for p in pos_list]}")

    # Find adjacent pairs
    for i in range(len(pos_list) - 1):
        p1, p2 = pos_list[i], pos_list[i + 1]
        if (p2 - p1) % N != 1:
            continue

        M1, M2 = pos_to_perm[p1], pos_to_perm[p2]

        fixed1 = get_fixed_points(M1)
        fixed2 = get_fixed_points(M2)
        cycles1 = get_cycles(M1)
        cycles2 = get_cycles(M2)

        print(f"\nPair {chr_idx(p1)} -> {chr_idx(p2)}:")
        print(f"  M1 fixed: {[chr_idx(f) for f in fixed1]}, cycles: {len(cycles1)}")
        print(f"  M2 fixed: {[chr_idx(f) for f in fixed2]}, cycles: {len(cycles2)}")

        # Find a valid conjugator
        # Enumerate all possibilities for this one pair

        valid_count = 0
        first_valid = None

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
                        valid_count += 1
                        if first_valid is None:
                            first_valid = D[:]

                if valid_count > 100:
                    break
            if valid_count > 100:
                break

        print(f"  Valid conjugators (partial enumeration): {valid_count}")

        if first_valid:
            print(f"  Sample D: {[chr_idx(d) for d in first_valid]}")

            # Analyze the constraint this D implies on the rotor
            # D(x) = R1^{-1}(p1)(R1(p1+1)(x))
            # R1(p)(x) = (R[(x+p)%N] - p) % N
            # R1^{-1}(p)(y) = (R_inv[(y+p)%N] - p) % N

            # D(x) = (R_inv[(R[(x+p2)%N] - p2 + p1)%N] - p1) % N
            #      = (R_inv[(R[(x+p2)%N] - 1)%N] - p1) % N  (since p2 = p1+1)

            # Let's derive constraints:
            # For each x, let a = (x + p2) % N, let v = D(x)
            # Then R_inv[(R[a] - 1) % N] = (v + p1) % N
            # Let w = (v + p1) % N
            # Then R[w] = (R[a] - 1) % N
            # So R[a] - R[w] = 1 (mod N)

            print("\n  Constraints from D:")
            constraints = []
            for x in range(N):
                a = (x + p2) % N
                w = (first_valid[x] + p1) % N
                constraints.append((a, w))
                if x < 5:
                    print(f"    R[{chr_idx(a)}] - R[{chr_idx(w)}] = 1 (mod 26)")

            # Check if constraints are consistent
            # Build a difference graph
            # R[a] = R[w] + 1
            diff = {}
            for a, w in constraints:
                key = (w, a)  # R[a] = R[w] + 1 means edge w -> a with weight 1
                if key in diff:
                    if diff[key] != 1:
                        print(f"    CONFLICT at {chr_idx(w)},{chr_idx(a)}")
                else:
                    diff[key] = 1

            print(f"  Constraint edges: {len(diff)}")

            # Try to build rotor from constraints
            from collections import deque

            edges = defaultdict(list)
            for (w, a), delta in diff.items():
                edges[w].append((a, delta))
                edges[a].append((w, -delta))

            R = [None] * N
            R[0] = 0

            queue = deque([0])
            visited = {0}

            while queue:
                curr = queue.popleft()
                for neighbor, d in edges[curr]:
                    expected = (R[curr] + d) % N
                    if R[neighbor] is None:
                        R[neighbor] = expected
                        if neighbor not in visited:
                            visited.add(neighbor)
                            queue.append(neighbor)
                    elif R[neighbor] != expected:
                        print(f"    Contradiction at {chr_idx(neighbor)}")

            assigned = sum(1 for r in R if r is not None)
            print(f"  Assigned {assigned}/26 rotor positions")

            if assigned < N:
                print(f"  Missing positions: {[chr_idx(i) for i in range(N) if R[i] is None]}")

            break  # Just analyze first pair

def main():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)

    # Pick one group with X as first rotor
    for rotor_name in ['X']:
        print(f"\n=== Analyzing Rotor {rotor_name} ===")

        relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 3]

        for group_key, group_data in relevant[:1]:
            print(f"\nGroup: {group_key}")
            debug_conjugator_analysis(group_data)

if __name__ == "__main__":
    random.seed(42)
    main()
