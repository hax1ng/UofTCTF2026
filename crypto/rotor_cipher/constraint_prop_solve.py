#!/usr/bin/env python3
"""
Constraint propagation solver for rotor cipher.

Key insight: For each group, enumerate valid (F1, F2) inner fixed point options.
Then combine across groups to find consistent R_base.
"""

import string
import re
from collections import defaultdict
from itertools import product, combinations

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm): inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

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
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]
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
    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]
    return complete

def get_fixed_points(perm):
    return tuple(sorted(i for i in range(N) if perm[i] == i))

def get_valid_F_options(group_data):
    """
    For a group, find all (F1, F2) pairs that give consistent constraints.
    Returns list of (F1, F2, constraints_dict).
    """
    valid_options = []

    for F1 in range(N):
        for F2 in range(F1 + 1, N):
            constraints = {}  # position -> value
            valid = True

            for r1_pos, perm, (f1, f2) in group_data:
                # R1_base[(f1 + r1_pos) % 26] ∈ {(F1 + r1_pos) % 26, (F2 + r1_pos) % 26}
                # R1_base[(f2 + r1_pos) % 26] ∈ {(F1 + r1_pos) % 26, (F2 + r1_pos) % 26}
                # And they must map to different values

                idx1 = (f1 + r1_pos) % N
                idx2 = (f2 + r1_pos) % N

                val_F1 = (F1 + r1_pos) % N
                val_F2 = (F2 + r1_pos) % N

                # Option A: idx1 -> val_F1, idx2 -> val_F2
                # Option B: idx1 -> val_F2, idx2 -> val_F1

                can_A = True
                can_B = True

                if idx1 in constraints:
                    if constraints[idx1] != val_F1:
                        can_A = False
                    if constraints[idx1] != val_F2:
                        can_B = False
                if idx2 in constraints:
                    if constraints[idx2] != val_F2:
                        can_A = False
                    if constraints[idx2] != val_F1:
                        can_B = False

                # Check if values conflict (same position different value)
                if idx1 == idx2:
                    # This would require f1 = f2 which shouldn't happen for fixed points
                    can_A = can_B = False

                if not can_A and not can_B:
                    valid = False
                    break

                # Choose one (prefer A if both valid)
                if can_A:
                    constraints[idx1] = val_F1
                    constraints[idx2] = val_F2
                else:
                    constraints[idx1] = val_F2
                    constraints[idx2] = val_F1

            if valid:
                # Verify constraints form valid partial permutation
                if len(set(constraints.values())) == len(constraints):
                    valid_options.append((F1, F2, constraints))

    return valid_options

def merge_constraints(c1, c2):
    """Merge two constraint dicts. Returns None if conflict."""
    merged = dict(c1)
    used_values = set(c1.values())

    for k, v in c2.items():
        if k in merged:
            if merged[k] != v:
                return None  # Position conflict
        else:
            if v in used_values:
                # Value already used at different position
                return None
            merged[k] = v
            used_values.add(v)

    return merged

def rotor_forward(rotor_base, x, pos):
    return (rotor_base[(x + pos) % N] - pos) % N

def check_rotor_against_group(rotor, group_data):
    if len(group_data) < 2:
        return True

    r1_pos0, perm0, _ = group_data[0]
    R1_perm = [rotor_forward(rotor, x, r1_pos0) for x in range(N)]
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

    for r1_pos, perm, _ in group_data[1:]:
        R1_p = [rotor_forward(rotor, x, r1_pos) for x in range(N)]
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        if expected != perm:
            return False

    return True

def extend_constraints_to_rotor(constraints, groups, rotor_name):
    """Try to extend partial constraints to full rotor."""
    rotor = [None] * N
    for k, v in constraints.items():
        rotor[k] = v

    used = set(constraints.values())
    remaining = sorted([i for i in range(N) if i not in used])
    empty = sorted([i for i in range(N) if rotor[i] is None])

    if len(remaining) != len(empty):
        return None

    relevant_groups = [gd for gk, gd in groups.items()
                       if gk[0][0] == rotor_name and len(gd) >= 2]

    # Backtracking search
    def backtrack(idx_pos):
        if idx_pos == len(empty):
            # Check all groups
            for gd in relevant_groups:
                if not check_rotor_against_group(rotor, gd):
                    return None
            return rotor[:]

        for i, val in enumerate(remaining):
            rotor[empty[idx_pos]] = val
            del remaining[i]

            result = backtrack(idx_pos + 1)
            if result:
                return result

            remaining.insert(i, val)
            rotor[empty[idx_pos]] = None

        return None

    return backtrack(0)

def solve_rotor(rotor_name, groups):
    """Solve for a single rotor using constraint propagation."""
    relevant_groups = [(gk, gd) for gk, gd in groups.items()
                       if gk[0][0] == rotor_name and len(gd) >= 2]

    if not relevant_groups:
        print(f"  No relevant groups for {rotor_name}")
        return None

    print(f"\n=== Solving for {rotor_name} ({len(relevant_groups)} groups) ===")

    # Get valid (F1, F2) options for each group
    group_options = []
    for gk, gd in relevant_groups:
        order, r2, r3 = gk
        options = get_valid_F_options(gd)
        print(f"  Group {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(options)} valid (F1,F2) options")
        if not options:
            print(f"    ERROR: No valid options!")
            return None
        group_options.append((gk, options))

    # Sort by number of options (most constrained first)
    group_options.sort(key=lambda x: len(x[1]))

    # Try to combine options across groups
    def search(group_idx, current_constraints):
        if group_idx == len(group_options):
            # Try to extend to full rotor
            print(f"  Trying to extend {len(current_constraints)} constraints...")
            rotor = extend_constraints_to_rotor(current_constraints, groups, rotor_name)
            if rotor:
                return rotor
            return None

        gk, options = group_options[group_idx]
        for F1, F2, constraints in options:
            merged = merge_constraints(current_constraints, constraints)
            if merged is not None:
                result = search(group_idx + 1, merged)
                if result:
                    return result

        return None

    return search(0, {})

def verify_rotor(rotor, groups, rotor_name):
    """Verify rotor against all groups."""
    relevant_groups = [(gk, gd) for gk, gd in groups.items()
                       if gk[0][0] == rotor_name and len(gd) >= 2]

    for gk, gd in relevant_groups:
        if not check_rotor_against_group(rotor, gd):
            return False
    return True

def recover_inner_and_reflector(RX, RY, RZ, groups, complete_perms):
    """Once we have rotors, recover the reflector from Inner permutations."""
    # For each group, compute Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2
    # Then solve for Ref

    rotors = {'X': RX, 'Y': RY, 'Z': RZ}

    print("\n=== Recovering Reflector ===")

    # Use a group with many permutations
    # Pick one where we can compute Inner reliably

    for gk, gd in groups.items():
        order, r2_pos, r3_pos = gk
        if len(gd) < 2:
            continue

        r1_name, r2_name, r3_name = order

        # Compute Inner from first permutation
        r1_pos0, perm0, _ = gd[0]
        R1 = rotors[r1_name]
        R1_perm = [rotor_forward(R1, x, r1_pos0) for x in range(N)]
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

        # Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2
        # where R2 = rotors[r2_name] at r2_pos, R3 = rotors[r3_name] at r3_pos

        R2 = rotors[r2_name]
        R3 = rotors[r3_name]

        R2_perm = [rotor_forward(R2, x, r2_pos) for x in range(N)]
        R3_perm = [rotor_forward(R3, x, r3_pos) for x in range(N)]
        R2_perm_inv = compute_inverse(R2_perm)
        R3_perm_inv = compute_inverse(R3_perm)

        # Inner = R2_perm_inv @ R3_perm_inv @ Ref @ R3_perm @ R2_perm
        # So: R2_perm @ Inner @ R2_perm_inv = R3_perm_inv @ Ref @ R3_perm
        # And: R3_perm @ R2_perm @ Inner @ R2_perm_inv @ R3_perm_inv = Ref

        Ref = compose(R3_perm, compose(R2_perm, compose(Inner, compose(R2_perm_inv, R3_perm_inv))))

        # Verify Ref is an involution
        is_involution = all(Ref[Ref[i]] == i for i in range(N))
        fixed_points = [i for i in range(N) if Ref[i] == i]

        print(f"\nFrom group {order} R2={chr_idx(r2_pos)} R3={chr_idx(r3_pos)}:")
        print(f"  Inner fixed points: {[chr_idx(i) for i in range(N) if Inner[i] == i]}")
        print(f"  Ref is involution: {is_involution}")
        print(f"  Ref fixed points: {[chr_idx(f) for f in fixed_points]}")

        if is_involution:
            # Extract pairs
            pairs = []
            seen = set()
            for i in range(N):
                if i not in seen and Ref[i] != i:
                    pairs.append((min(i, Ref[i]), max(i, Ref[i])))
                    seen.add(i)
                    seen.add(Ref[i])
            pairs.sort()
            print(f"  Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in pairs]}")
            return Ref, pairs, fixed_points

    return None, None, None

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    print(f"Found {len(complete_perms)} complete permutations in {len(groups)} groups\n")

    rotors_found = {}

    for rotor_name in ['X', 'Y', 'Z']:
        rotor = solve_rotor(rotor_name, groups)
        if rotor:
            if verify_rotor(rotor, groups, rotor_name):
                print(f"\n*** VERIFIED R{rotor_name}: {''.join(chr_idx(r) for r in rotor)} ***")
                rotors_found[rotor_name] = rotor
            else:
                print(f"  Verification FAILED for {rotor_name}")
        else:
            print(f"\n  Could not find {rotor_name}")

    if len(rotors_found) == 3:
        print("\n" + "="*60)
        print("ALL ROTORS FOUND!")
        print("="*60)

        for name in ['X', 'Y', 'Z']:
            print(f"R{name}: {''.join(chr_idx(r) for r in rotors_found[name])}")

        # Recover reflector
        Ref, pairs, fixed = recover_inner_and_reflector(
            rotors_found['X'], rotors_found['Y'], rotors_found['Z'],
            groups, complete_perms
        )

        if Ref:
            print("\n=== FLAG COMPONENTS ===")
            print(f"RX = {''.join(chr_idx(r) for r in rotors_found['X'])}")
            print(f"RY = {''.join(chr_idx(r) for r in rotors_found['Y'])}")
            print(f"RZ = {''.join(chr_idx(r) for r in rotors_found['Z'])}")
            print(f"Ref pairs: {pairs}")
            print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")

            # Format flag
            ref_str = "_".join(f"{chr_idx(a)}{chr_idx(b)}" for a, b in sorted(pairs))
            flag = f"uoftctf{{{rotors_found['X']}_{''.join(chr_idx(r) for r in rotors_found['Y'])}_{''.join(chr_idx(r) for r in rotors_found['Z'])}_{ref_str}}}"
            print(f"\nPotential flag format (check exact format in challenge):")
            print(flag)

if __name__ == "__main__":
    main()
