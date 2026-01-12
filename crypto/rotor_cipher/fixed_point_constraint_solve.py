#!/usr/bin/env python3
"""
Solve using fixed point constraints more rigorously.

Key insight: If F1, F2 are fixed points of Inner, and M_p has fixed points f1_p, f2_p,
then R1(p)^(-1)(F1) and R1(p)^(-1)(F2) are f1_p, f2_p (in some order).

This means: R_base[(f_p + p) % 26] ∈ {(F1 + p) % 26, (F2 + p) % 26}

For the same group (same Inner, same F1/F2):
{R_base[(a+p)] - p, R_base[(b+p)] - p} = {F1, F2} for all (p, a, b) in group.

This gives us strong constraints on R_base values.
"""

import string
import re
from collections import defaultdict
from itertools import permutations, combinations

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

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

def check_group_consistency(rotor, group_data):
    if len(group_data) < 2:
        return True
    r1_pos0, perm0 = group_data[0]
    R1_perm = rotor_forward_perm(rotor, r1_pos0)
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))
    for r1_pos, perm in group_data[1:]:
        R1_p = rotor_forward_perm(rotor, r1_pos)
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        if expected != perm:
            return False
    return True

def extract_fixed_point_constraints(groups, rotor_name):
    """
    Extract constraints from fixed points.

    For each group, all positions share the same Inner fixed points F1, F2.
    For position p with observed fixed points (a, b):
    R_base[(a+p)%26] ∈ {F1+p, F2+p} (mod 26)
    R_base[(b+p)%26] ∈ {F1+p, F2+p} (mod 26)

    Returns constraints grouped by shared (F1, F2).
    """
    constraints_by_group = []

    relevant = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == rotor_name and len(gd) >= 2]

    for gk, gd in relevant:
        order, r2, r3 = gk

        group_constraints = []
        for r1_pos, perm, fixed in gd:
            if len(fixed) != 2:
                continue
            a, b = fixed
            # R_base positions: (a + r1_pos) % 26, (b + r1_pos) % 26
            # These must map to {F1 + r1_pos, F2 + r1_pos} % 26
            pos_a = (a + r1_pos) % N
            pos_b = (b + r1_pos) % N
            group_constraints.append((r1_pos, pos_a, pos_b, a, b))

        if group_constraints:
            constraints_by_group.append((gk, group_constraints))

    return constraints_by_group

def try_solve_rotor(constraints_by_group, rotor_name, groups):
    """
    Try to solve for rotor using fixed point constraints.

    Key insight: For a group with positions p, q:
    {R_base[(a_p+p)] - p, R_base[(b_p+p)] - p} = {F1, F2}
    {R_base[(a_q+q)] - q, R_base[(b_q+q)] - q} = {F1, F2}

    So these sets must be equal.
    """
    print(f"\n=== Solving for rotor {rotor_name} ===")
    print(f"  {len(constraints_by_group)} groups with constraints")

    # For each group, the constraint is:
    # R_base[pos_a] - r1_pos ≡ F1 or F2 (mod 26)
    # R_base[pos_b] - r1_pos ≡ F1 or F2 (mod 26)
    # And {R_base[pos_a] - r1_pos, R_base[pos_b] - r1_pos} = {F1, F2}

    # Try to find R_base by propagation
    # Start with R_base[0] = some value, propagate constraints

    best_rotor = None
    best_score = 0

    # Try different starting values
    for start_val in range(N):
        R_base = [None] * N
        R_base[0] = start_val
        used = {start_val}

        # Try to propagate
        changed = True
        while changed:
            changed = False

            for gk, gc in constraints_by_group:
                # Within a group, {R_base[pos_a] - r1_pos, R_base[pos_b] - r1_pos} must be consistent
                known_sets = []

                for r1_pos, pos_a, pos_b, a, b in gc:
                    if R_base[pos_a] is not None and R_base[pos_b] is not None:
                        f1 = (R_base[pos_a] - r1_pos) % N
                        f2 = (R_base[pos_b] - r1_pos) % N
                        known_sets.append(frozenset([f1, f2]))

                if not known_sets:
                    continue

                # All sets should be the same
                if len(set(known_sets)) > 1:
                    # Inconsistency - try different assignment
                    break

                target_set = known_sets[0]
                F1, F2 = sorted(target_set)

                # Propagate to unknowns
                for r1_pos, pos_a, pos_b, a, b in gc:
                    # pos_a and pos_b must map to {F1 + r1_pos, F2 + r1_pos}
                    expected = {(F1 + r1_pos) % N, (F2 + r1_pos) % N}

                    if R_base[pos_a] is None and R_base[pos_b] is not None:
                        # pos_a must complete the pair
                        remaining = expected - {R_base[pos_b]}
                        if len(remaining) == 1:
                            val = list(remaining)[0]
                            if val not in used:
                                R_base[pos_a] = val
                                used.add(val)
                                changed = True

                    if R_base[pos_b] is None and R_base[pos_a] is not None:
                        remaining = expected - {R_base[pos_a]}
                        if len(remaining) == 1:
                            val = list(remaining)[0]
                            if val not in used:
                                R_base[pos_b] = val
                                used.add(val)
                                changed = True

        # Count how many positions are filled
        filled = sum(1 for v in R_base if v is not None)
        if filled > best_score:
            best_score = filled
            best_rotor = R_base[:]
            print(f"  Start {chr_idx(start_val)}: filled {filled}/26")

    return best_rotor, best_score

def solve_with_enumeration(constraints_by_group, rotor_name, groups):
    """
    Try to find rotor by enumerating possible (F1, F2) for each group
    and checking consistency.
    """
    print(f"\n=== Enumeration approach for rotor {rotor_name} ===")

    # For each group, enumerate possible F1, F2 values
    # A group with positions p1, p2, ... gives us:
    # {R_base[a1+p1]-p1, R_base[b1+p1]-p1} = {F1, F2}
    # {R_base[a2+p2]-p2, R_base[b2+p2]-p2} = {F1, F2}

    # Build equation system: R_base[x] = y
    # From one group, if we fix F1, F2, we get constraints:
    # R_base[a+p] ∈ {F1+p, F2+p}

    # Try each pair (F1, F2) for the first group and propagate
    if not constraints_by_group:
        return None

    first_gk, first_gc = constraints_by_group[0]

    best_solution = None
    best_score = 0

    for F1 in range(N):
        for F2 in range(F1+1, N):  # F2 > F1 to avoid duplicates
            # For this (F1, F2), build constraints on R_base
            R_constraints = defaultdict(set)  # pos -> set of possible values

            valid = True
            for gk, gc in constraints_by_group:
                # Assume all groups have the same Inner (wrong! different groups have different r2, r3)
                # Each group has its OWN F1, F2
                pass

            # Actually, different groups have different Inner, so different (F1, F2)
            # We need a different approach
            break
        break

    # Better approach: use one group at a time
    # For each group, the relationship between different positions gives us
    # difference constraints on R_base

    print("  Trying difference constraints...")

    # For two positions p, q in same group with fixed points (a_p, b_p) and (a_q, b_q):
    # {R_base[a_p+p] - p, R_base[b_p+p] - p} = {R_base[a_q+q] - q, R_base[b_q+q] - q}
    #
    # This gives us 4 equations (need to match the sets):
    # Either:
    #   R_base[a_p+p] - p = R_base[a_q+q] - q AND R_base[b_p+p] - p = R_base[b_q+q] - q
    # Or:
    #   R_base[a_p+p] - p = R_base[b_q+q] - q AND R_base[b_p+p] - p = R_base[a_q+q] - q
    #
    # Rearranging:
    # R_base[a_p+p] - R_base[a_q+q] = p - q (mod 26)  [case 1]
    # R_base[b_p+p] - R_base[b_q+q] = p - q (mod 26)  [case 1]
    # OR
    # R_base[a_p+p] - R_base[b_q+q] = p - q (mod 26)  [case 2]
    # R_base[b_p+p] - R_base[a_q+q] = p - q (mod 26)  [case 2]

    # These are difference constraints! We can build a graph where:
    # Edge (i, j) with weight w means R_base[i] - R_base[j] = w (mod 26)

    from collections import deque

    # Build all possible constraints (both cases)
    all_constraints = []

    for gk, gc in constraints_by_group:
        if len(gc) < 2:
            continue

        for i in range(len(gc)):
            for j in range(i+1, len(gc)):
                p, pos_a_p, pos_b_p, _, _ = gc[i]
                q, pos_a_q, pos_b_q, _, _ = gc[j]

                diff = (p - q) % N

                # Case 1: a_p matches a_q, b_p matches b_q
                c1 = [(pos_a_p, pos_a_q, diff), (pos_b_p, pos_b_q, diff)]

                # Case 2: a_p matches b_q, b_p matches a_q
                c2 = [(pos_a_p, pos_b_q, diff), (pos_b_p, pos_a_q, diff)]

                all_constraints.append((c1, c2))

    print(f"  Generated {len(all_constraints)} constraint pairs")

    # Try to find assignment by backtracking on constraint choices
    # This is 2^n which might be too large

    # Alternative: use graph connectivity
    # Build graph where nodes are R_base positions and edges encode differences

    def try_assignment(choices):
        """Try a specific set of choices and check consistency."""
        diff_graph = defaultdict(list)  # pos -> [(other_pos, diff)]

        for idx, (c1, c2) in enumerate(all_constraints):
            chosen = c1 if choices[idx] == 0 else c2
            for pos_i, pos_j, diff in chosen:
                diff_graph[pos_i].append((pos_j, diff))
                diff_graph[pos_j].append((pos_i, (-diff) % N))

        # Check for consistency: do BFS from position 0
        # If we reach same node with different values, inconsistent
        assigned = {}

        for start in range(N):
            if start in assigned:
                continue
            if start not in diff_graph:
                continue

            assigned[start] = 0  # Arbitrary starting value
            queue = deque([start])

            while queue:
                pos = queue.popleft()

                for other, diff in diff_graph[pos]:
                    expected = (assigned[pos] - diff) % N

                    if other in assigned:
                        if assigned[other] != expected:
                            return None  # Inconsistent
                    else:
                        assigned[other] = expected
                        queue.append(other)

        if len(assigned) < N:
            # Not all positions determined
            return assigned

        # Build R_base from relative values
        # assigned[i] = R_base[i] - R_base[0]
        # So R_base[i] = assigned[i] + R_base[0]
        # For R_base to be a permutation, all assigned[i] must be distinct

        if len(set(assigned.values())) != len(assigned):
            return None

        return assigned

    # Since 2^n is too large, try greedy approach
    # For each constraint, pick the choice that's consistent with current graph

    chosen = []
    for c1, c2 in all_constraints:
        # Try c1
        test_chosen = chosen + [0]
        result = try_assignment(test_chosen + [0] * (len(all_constraints) - len(test_chosen)))
        if result is not None:
            chosen.append(0)
            continue

        # Try c2
        test_chosen = chosen + [1]
        result = try_assignment(test_chosen + [0] * (len(all_constraints) - len(test_chosen)))
        if result is not None:
            chosen.append(1)
            continue

        # Neither works with current choices, backtrack needed
        # For now, just pick 0
        chosen.append(0)

    result = try_assignment(chosen)

    if result and len(result) > 0:
        print(f"  Found partial assignment: {len(result)}/26 positions")

        # Try each offset to make it a valid permutation
        for offset in range(N):
            R_base = [None] * N
            for pos, rel_val in result.items():
                R_base[pos] = (rel_val + offset) % N

            # Check if it's a valid permutation
            if None not in R_base and len(set(R_base)) == N:
                # Verify against full constraints
                relevant = {k: [(r1, p) for r1, p, _ in gd]
                           for k, gd in groups.items()
                           if k[0][0] == rotor_name and len(gd) >= 2}

                all_consistent = all(check_group_consistency(R_base, gd)
                                    for gd in relevant.values())

                if all_consistent:
                    print(f"  FOUND VALID ROTOR {rotor_name}!")
                    print(f"  {''.join(chr_idx(r) for r in R_base)}")
                    return R_base

    return None

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        fixed = get_fixed_points(perm)
        groups[group_key].append((r1, perm, fixed))

    print(f"Built {len(complete_perms)} complete permutations in {len(groups)} groups")

    # Solve for each rotor
    rotors = {}

    for rotor_name in ['X', 'Y', 'Z']:
        constraints = extract_fixed_point_constraints(groups, rotor_name)

        # Try enumeration approach
        rotor = solve_with_enumeration(constraints, rotor_name, groups)

        if rotor:
            rotors[rotor_name] = rotor
        else:
            print(f"  Failed to find {rotor_name} with enumeration")

    if len(rotors) == 3:
        print("\n" + "="*60)
        print("ALL ROTORS FOUND!")
        for name in ['X', 'Y', 'Z']:
            print(f"R{name}: {''.join(chr_idx(r) for r in rotors[name])}")

if __name__ == "__main__":
    main()
