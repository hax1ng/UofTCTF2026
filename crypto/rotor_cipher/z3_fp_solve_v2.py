#!/usr/bin/env python3
"""
Z3 solver with corrected modular arithmetic.

The key issue: Z3's % operator can return negative values for negative inputs.
We need to ensure proper modular arithmetic.
"""

import string
import re
from collections import defaultdict
from z3 import *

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

def mod26(x):
    """Proper modulo 26 for Z3 that handles negative values."""
    return (x % N + N) % N

def solve_rotor_z3_v2(groups, rotor_name, complete_perms):
    """
    Solve for a rotor using Z3 with fixed-point constraints.
    Uses BitVec instead of Int for proper modular arithmetic.
    """
    print(f"\n=== Solving for Rotor {rotor_name} using Z3 v2 ===")

    relevant = [(k, v) for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2]
    print(f"Found {len(relevant)} relevant groups")

    if not relevant:
        return None

    # Create Z3 variables using BitVec for proper modular arithmetic
    R = [Int(f'R_{i}') for i in range(N)]

    solver = Solver()
    solver.set("timeout", 120000)  # 2 minute timeout

    # Range constraints
    for i in range(N):
        solver.add(R[i] >= 0, R[i] < N)

    # Distinct constraint (permutation)
    solver.add(Distinct(R))

    constraint_count = 0

    for group_idx, (group_key, group_data) in enumerate(relevant):
        order, r2, r3 = group_key

        # Get all positions with 2 fixed points in this group
        valid_positions = [(r1_pos, perm, get_fixed_points(perm))
                          for r1_pos, perm in group_data
                          if len(get_fixed_points(perm)) == 2]

        if len(valid_positions) < 2:
            continue

        print(f"  Group {group_idx}: {len(valid_positions)} positions with 2 fixed points")

        # For this group, Inner's fixed points are the same for all positions
        # We'll use the first position to establish the relationship

        # Instead of creating F1, F2 variables, we use the constraint that
        # R1(p1)(f1_at_p1) and R1(p1)(f2_at_p1) should equal
        # R1(p2)(f1_at_p2) and R1(p2)(f2_at_p2) as SETS

        # Let's take pairs of positions
        for i in range(len(valid_positions)):
            for j in range(i + 1, min(i + 3, len(valid_positions))):  # Limit pairs
                p1, perm1, fixed1 = valid_positions[i]
                p2, perm2, fixed2 = valid_positions[j]

                f1_1, f2_1 = fixed1
                f1_2, f2_2 = fixed2

                # R1(p)(x) = (R[(x + p) % N] - p) % N
                # At position p1: R1(p1)(f1_1), R1(p1)(f2_1) are Inner's fixed points
                # At position p2: R1(p2)(f1_2), R1(p2)(f2_2) are Inner's fixed points
                # These two sets should be equal

                idx_p1_f1 = (f1_1 + p1) % N
                idx_p1_f2 = (f2_1 + p1) % N
                idx_p2_f1 = (f1_2 + p2) % N
                idx_p2_f2 = (f2_2 + p2) % N

                # val_p1_f1 = (R[idx_p1_f1] - p1) % N, etc.
                # We need: {val_p1_f1, val_p1_f2} == {val_p2_f1, val_p2_f2}

                # For proper modulo handling:
                # (R[idx] - p) % N = (R[idx] + (N - p)) % N

                v1_1 = (R[idx_p1_f1] + (N - p1)) % N
                v1_2 = (R[idx_p1_f2] + (N - p1)) % N
                v2_1 = (R[idx_p2_f1] + (N - p2)) % N
                v2_2 = (R[idx_p2_f2] + (N - p2)) % N

                # Two sets equal: either (v1_1==v2_1 and v1_2==v2_2) or (v1_1==v2_2 and v1_2==v2_1)
                solver.add(Or(
                    And(v1_1 == v2_1, v1_2 == v2_2),
                    And(v1_1 == v2_2, v1_2 == v2_1)
                ))

                constraint_count += 1

    print(f"Added {constraint_count} set-equality constraints")
    print("Solving...")
    result = solver.check()

    if result == sat:
        model = solver.model()
        rotor = [model[R[i]].as_long() for i in range(N)]
        print(f"Found rotor: {''.join(chr_idx(r) for r in rotor)}")

        # Verify
        valid = verify_rotor_with_all_groups(rotor, relevant)
        print(f"Verification: {valid}")

        if valid:
            return rotor
        else:
            print("Found solution doesn't verify - trying to find more solutions...")
            # Try to find another solution
            for attempt in range(10):
                # Block current solution
                solver.add(Or([R[i] != rotor[i] for i in range(N)]))
                result = solver.check()
                if result == sat:
                    model = solver.model()
                    rotor = [model[R[i]].as_long() for i in range(N)]
                    print(f"  Attempt {attempt+1}: {''.join(chr_idx(r) for r in rotor)}")
                    if verify_rotor_with_all_groups(rotor, relevant):
                        print(f"  Valid!")
                        return rotor
                else:
                    break
    else:
        print(f"No solution found: {result}")

    return None

def verify_rotor_with_all_groups(rotor, groups):
    """Verify rotor gives consistent Inner across all groups."""
    def get_R_perm(r, p):
        return [(r[(x + p) % N] - p) % N for x in range(N)]

    for group_key, group_data in groups:
        if len(group_data) < 2:
            continue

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

    # Solve for each rotor using Z3
    rotors = {}
    for name in ['X', 'Y', 'Z']:
        R = solve_rotor_z3_v2(groups, name, complete_perms)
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
    else:
        print(f"\nOnly found {len(rotors)} rotors")

if __name__ == "__main__":
    main()
