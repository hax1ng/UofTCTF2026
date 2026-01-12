#!/usr/bin/env python3
"""
Z3-based solver for rotor cipher.
Uses the constraint that observed permutations must be consistent with rotor wirings.
"""

import string
import re
from collections import defaultdict
from z3 import *

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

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
    # Complete involutions
    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]
    return complete

def get_fixed_points(perm):
    return tuple(sorted(i for i in range(N) if perm[i] == i))

def solve_with_z3():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    print(f"Found {len(complete_perms)} complete permutations")

    # Create Z3 variables for each rotor: RX[i] = j means RX maps position i to value j
    RX = [Int(f'RX_{i}') for i in range(N)]
    RY = [Int(f'RY_{i}') for i in range(N)]
    RZ = [Int(f'RZ_{i}') for i in range(N)]
    Ref = [Int(f'Ref_{i}') for i in range(N)]

    solver = Solver()

    # Constraint: each rotor is a permutation (bijection)
    for R in [RX, RY, RZ, Ref]:
        for i in range(N):
            solver.add(And(R[i] >= 0, R[i] < 26))
        solver.add(Distinct(R))

    # Constraint: Ref is an involution (Ref[Ref[i]] = i) with exactly 2 fixed points
    for i in range(N):
        # Ref[Ref[i]] == i - but this requires array indexing which Z3 handles specially
        pass  # We'll handle this differently

    # For now, let's try a different approach:
    # Encode the encryption equation directly for each known plaintext-ciphertext pair

    # The constraint for each (pt, ct) pair at state (order, positions):
    # ct = Ref[R3[R2[R1[pt + p1] - p1 + p2] - p2 + p3] - p3]
    # then through inverse rotors back

    # This is complex. Let's use a simpler approach:
    # Build the full permutation constraints from observed data

    # For a group where only R1 varies, we have:
    # M_p = R1(p)^(-1) @ Inner @ R1(p)
    # where Inner = R2(r2)^(-1) @ R3(r3)^(-1) @ Ref @ R3(r3) @ R2(r2)

    # From the fixed points, we know Inner has 2 fixed points F1, F2
    # And M_p has fixed points f1(p), f2(p) such that R1(p)(f_i(p)) = F_i

    # This gives us: RX_base[(f_i(p) + p) % 26] = (F_i + p) % 26

    # Let's use this constraint approach

    print("\n=== Analyzing groups ===")

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    # Find groups with multiple data points (these give constraints on first rotor)
    rotor_constraints = {'X': [], 'Y': [], 'Z': []}

    for group_key, group_data in groups.items():
        if len(group_data) < 2:
            continue

        order, r2, r3 = group_key
        first_rotor = order[0]

        # Try all possible (F1, F2) pairs for Inner fixed points
        for F1 in range(N):
            for F2 in range(F1+1, N):
                # Check if this (F1, F2) pair is consistent
                constraints = {}
                valid = True

                for r1_pos, perm, (f1, f2) in group_data:
                    # R1(r1_pos)(f1) should be F1 or F2
                    # R1(r1_pos)(f2) should be the other one

                    # R1(p)(x) = (R1_base[(x + p) % 26] - p) % 26 = F
                    # So R1_base[(x + p) % 26] = (F + p) % 26

                    idx1 = (f1 + r1_pos) % N
                    idx2 = (f2 + r1_pos) % N

                    # Option A: f1 -> F1, f2 -> F2
                    val1_a = (F1 + r1_pos) % N
                    val2_a = (F2 + r1_pos) % N

                    # Option B: f1 -> F2, f2 -> F1
                    val1_b = (F2 + r1_pos) % N
                    val2_b = (F1 + r1_pos) % N

                    ok_a = (idx1 not in constraints or constraints[idx1] == val1_a) and \
                           (idx2 not in constraints or constraints[idx2] == val2_a)
                    ok_b = (idx1 not in constraints or constraints[idx1] == val1_b) and \
                           (idx2 not in constraints or constraints[idx2] == val2_b)

                    if not ok_a and not ok_b:
                        valid = False
                        break

                    if ok_a:
                        constraints[idx1] = val1_a
                        constraints[idx2] = val2_a
                    else:
                        constraints[idx1] = val1_b
                        constraints[idx2] = val2_b

                if valid and len(set(constraints.values())) == len(constraints):
                    # Check if constraints form a valid partial permutation
                    rotor_constraints[first_rotor].append({
                        'group': group_key,
                        'F1': F1, 'F2': F2,
                        'constraints': constraints,
                        'n_perms': len(group_data)
                    })

    # Analyze constraints for each rotor
    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n=== Rotor {rotor_name} ===")
        all_constraints = rotor_constraints[rotor_name]
        print(f"Found {len(all_constraints)} candidate constraint sets")

        # Group by number of constraints (more is better)
        by_size = defaultdict(list)
        for c in all_constraints:
            by_size[len(c['constraints'])].append(c)

        for size in sorted(by_size.keys(), reverse=True)[:3]:
            print(f"  {len(by_size[size])} sets with {size} constraints")
            for c in by_size[size][:2]:
                order, r2, r3 = c['group']
                print(f"    Group ({order[0]},{order[1]},{order[2]}) R2={chr_idx(r2)} R3={chr_idx(r3)}: F1={chr_idx(c['F1'])}, F2={chr_idx(c['F2'])}")
                print(f"      Constraints: {dict((chr_idx(k), chr_idx(v)) for k,v in c['constraints'].items())}")

    # Try to find consistent rotor wiring for Z (often most constrained)
    print("\n=== Trying to find Z rotor ===")

    z_constraints = rotor_constraints['Z']
    if not z_constraints:
        print("No constraints for Z rotor!")
        return

    # Find the constraint set with most constraints
    best = max(z_constraints, key=lambda c: len(c['constraints']))
    print(f"Best constraint set has {len(best['constraints'])} constraints")
    print(f"  Group: {best['group']}, F1={chr_idx(best['F1'])}, F2={chr_idx(best['F2'])}")

    # Try to extend to full permutation using Z3
    constraints = best['constraints']

    # Create integer variables for unknown positions
    rotor = [Int(f'Z_{i}') for i in range(N)]
    s = Solver()

    # All values must be 0-25
    for i in range(N):
        s.add(And(rotor[i] >= 0, rotor[i] < 26))

    # All values must be distinct
    s.add(Distinct(rotor))

    # Add known constraints
    for pos, val in constraints.items():
        s.add(rotor[pos] == val)

    print("\nSearching for valid Z rotor...")

    if s.check() == sat:
        m = s.model()
        z_wiring = [m.evaluate(rotor[i]).as_long() for i in range(N)]
        print(f"Found Z rotor: {''.join(chr_idx(v) for v in z_wiring)}")

        # Verify against all Z-first groups
        verify_rotor('Z', z_wiring, groups, complete_perms)
    else:
        print("No valid Z rotor found with these constraints")
        # Try other constraint sets
        print("\nTrying other constraint sets...")
        for c in sorted(z_constraints, key=lambda x: len(x['constraints']), reverse=True)[:10]:
            s = Solver()
            rotor = [Int(f'Z_{i}') for i in range(N)]
            for i in range(N):
                s.add(And(rotor[i] >= 0, rotor[i] < 26))
            s.add(Distinct(rotor))
            for pos, val in c['constraints'].items():
                s.add(rotor[pos] == val)

            if s.check() == sat:
                m = s.model()
                z_wiring = [m.evaluate(rotor[i]).as_long() for i in range(N)]
                print(f"\nFound candidate from group {c['group']}: {''.join(chr_idx(v) for v in z_wiring)}")
                if verify_rotor('Z', z_wiring, groups, complete_perms):
                    print("  VERIFIED!")
                    break
                else:
                    print("  Failed verification")

def verify_rotor(name, wiring, groups, complete_perms):
    """Verify that a rotor wiring is consistent with observed permutations."""

    def compute_inverse(perm):
        inv = [0] * N
        for i, p in enumerate(perm): inv[p] = i
        return inv

    def compose(p1, p2):
        return [p1[p2[i]] for i in range(N)]

    def rotor_forward(rotor_base, x, pos):
        return (rotor_base[(x + pos) % N] - pos) % N

    rotor_inv = compute_inverse(wiring)

    # For each group where this rotor is first, check consistency
    consistent_groups = 0
    total_groups = 0

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        if order[0] != name:
            continue
        if len(group_data) < 2:
            continue

        total_groups += 1

        # Compute Inner from first permutation
        r1_pos0, perm0, _ = group_data[0]
        R1_perm = [rotor_forward(wiring, x, r1_pos0) for x in range(N)]
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

        # Check other positions
        all_match = True
        for r1_pos, perm, _ in group_data[1:]:
            R1_p = [rotor_forward(wiring, x, r1_pos) for x in range(N)]
            R1_p_inv = compute_inverse(R1_p)
            expected = compose(R1_p_inv, compose(Inner, R1_p))
            if expected != perm:
                all_match = False
                break

        if all_match:
            consistent_groups += 1

    print(f"  Verified against {consistent_groups}/{total_groups} groups")
    return consistent_groups == total_groups

if __name__ == "__main__":
    solve_with_z3()
