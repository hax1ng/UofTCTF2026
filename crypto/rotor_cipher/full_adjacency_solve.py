#!/usr/bin/env python3
"""
Full adjacency solver using both fixed point AND 2-cycle constraints.

Key insight: The conjugator D must map:
1. Fixed points of M_p to fixed points of M_q (2 choices)
2. Each 2-cycle of M_p to a 2-cycle of M_q (12! choices for matching, 2^12 for orientation)

Combined with the shift function structure, this gives us strong constraints.
"""

import string
import re
from collections import defaultdict
from itertools import product

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm): inv[p] = i
    return inv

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

def get_cycles(perm):
    """Get 2-cycles of an involution."""
    cycles = []
    seen = set()
    for a in range(N):
        if a not in seen and perm[a] != a:
            cycles.append((a, perm[a]))
            seen.add(a)
            seen.add(perm[a])
    return cycles

def compute_shift_constraints(p, M_p, M_q):
    """
    For consecutive positions p and p+1, compute all valid shift assignments.

    The conjugator D must map M_p's structure to M_q's structure.
    D(x) = (shift((x + p) % 26) - p - 1) % 26

    Returns a list of valid full shift assignments (dict: entry -> target).
    """
    fixed_p = [i for i in range(N) if M_p[i] == i]
    fixed_q = [i for i in range(N) if M_q[i] == i]
    cycles_p = get_cycles(M_p)
    cycles_q = get_cycles(M_q)

    valid_shifts = []

    # Try both fixed point mappings
    for fixed_map in [(0, 1), (1, 0)]:
        # D(fixed_p[0]) = fixed_q[fixed_map[0]]
        # D(fixed_p[1]) = fixed_q[fixed_map[1]]

        # entry = (x + p) % 26
        # shift(entry) = (D(x) + p + 1) % 26

        shift = {}

        # Fixed point constraints
        for i in [0, 1]:
            x = fixed_p[i]
            D_x = fixed_q[fixed_map[i]]
            entry = (x + p) % N
            target = (D_x + p + 1) % N
            if entry in shift and shift[entry] != target:
                break  # Contradiction
            if entry == target:
                # Self-loop: a can't follow itself in a permutation
                # But wait, this is shift[entry] = target, which means R_base[(R_inv[entry]+1)%26] = target
                # This doesn't mean entry follows entry, it means target follows entry in R_base
                # Actually, shift[entry] = target means: in R_base, target is at position (R_inv[entry] + 1) % 26
                # And entry is at position R_inv[entry]
                # So target follows entry in R_base (as VALUES, not positions)
                # This is only impossible if entry == target AND entry needs to follow itself
                # But entry and target are different values in general
                pass
            shift[entry] = target
        else:
            # Try all cycle matchings
            # For 12 cycles, there are 12! ways to match them - way too many
            # But we can try a greedy approach: match cycles that give consistent shifts

            # For each cycle (a, b) in M_p, D(a), D(b) must form a cycle in M_q
            # So either D(a) = c and D(b) = d for some (c, d) in cycles_q
            # Or D(a) = d and D(b) = c

            # Let's try to propagate constraints
            remaining_p = list(cycles_p)
            remaining_q = list(cycles_q)

            def try_match(shift_partial, rem_p, rem_q):
                if not rem_p:
                    # All cycles matched, check if shift is valid
                    return [dict(shift_partial)]

                (a, b) = rem_p[0]
                results = []

                for i, (c, d) in enumerate(rem_q):
                    new_rem_q = rem_q[:i] + rem_q[i+1:]

                    # Try matching (a,b) -> (c,d)
                    for D_a, D_b in [(c, d), (d, c)]:
                        entry_a = (a + p) % N
                        entry_b = (b + p) % N
                        target_a = (D_a + p + 1) % N
                        target_b = (D_b + p + 1) % N

                        # Check consistency
                        conflict = False
                        if entry_a in shift_partial and shift_partial[entry_a] != target_a:
                            conflict = True
                        if entry_b in shift_partial and shift_partial[entry_b] != target_b:
                            conflict = True

                        if not conflict:
                            new_shift = dict(shift_partial)
                            new_shift[entry_a] = target_a
                            new_shift[entry_b] = target_b
                            results.extend(try_match(new_shift, rem_p[1:], new_rem_q))

                return results

            valid_shifts.extend(try_match(shift, remaining_p, remaining_q))
            continue  # Don't break here, continue with next fixed_map

    return valid_shifts

def solve_with_shift_propagation(rotor_name, groups):
    """
    Use shift constraints from all consecutive pairs to find the rotor.
    """
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name}

    all_constraints = []

    for group_key, group_data in relevant_groups.items():
        order, r2, r3 = group_key
        sorted_data = sorted(group_data, key=lambda x: x[0])

        for i in range(len(sorted_data) - 1):
            p, M_p, _ = sorted_data[i]
            q, M_q, _ = sorted_data[i + 1]

            if (q - p) % N != 1:
                continue

            shifts = compute_shift_constraints(p, M_p, M_q)
            print(f"  p={chr_idx(p)}: {len(shifts)} valid shift assignments")

            if not shifts:
                print(f"    WARNING: No valid shifts for p={chr_idx(p)}!")
                return None

            all_constraints.append(shifts)

    if not all_constraints:
        return None

    print(f"\n  Total: {len(all_constraints)} consecutive pairs")

    # Find intersection of all valid shift assignments
    # Start with first constraint's options
    current_options = all_constraints[0]

    for i, next_options in enumerate(all_constraints[1:], 1):
        new_options = []
        for curr in current_options:
            for next_opt in next_options:
                # Try to merge
                merged = dict(curr)
                conflict = False
                for k, v in next_opt.items():
                    if k in merged and merged[k] != v:
                        conflict = True
                        break
                    merged[k] = v

                if not conflict:
                    # Check if merged shift can form a valid permutation
                    # shift[a] = b means in R_base, value b is at position (R_inv[a] + 1) % 26
                    # where R_inv[a] is the position of value a
                    # So b follows a in R_base (as values)

                    # Check: no self-loops (a -> a)
                    # Check: at most one successor per value
                    # Check: at most one predecessor per value (since it's a permutation successor graph)

                    successors = {}  # value a -> successor b
                    predecessors = {}  # value b -> predecessor a

                    valid = True
                    for a, b in merged.items():
                        if a == b:
                            valid = False
                            break
                        if a in successors and successors[a] != b:
                            valid = False
                            break
                        if b in predecessors and predecessors[b] != a:
                            valid = False
                            break
                        successors[a] = b
                        predecessors[b] = a

                    if valid:
                        new_options.append(merged)

        current_options = new_options
        print(f"  After constraint {i+1}: {len(current_options)} options remain")

        if not current_options:
            print(f"  Contradiction after constraint {i+1}!")
            return None

    print(f"\n  Final: {len(current_options)} consistent shift assignments")

    # For each remaining option, try to extend to full permutation
    for shift in current_options[:10]:  # Try first 10
        print(f"\n  Trying shift with {len(shift)} defined entries...")

        # The shift function determines R_base up to rotational symmetry
        # shift[a] = R_base[(R_inv[a] + 1) % 26]
        # This means: in R_base, value shift[a] follows value a

        # Build adjacency graph from shift
        successors = {}
        for a, b in shift.items():
            successors[a] = b

        # Try to complete the permutation
        # We need 26 edges forming a single cycle

        # Find connected components
        visited = set()
        components = []
        for start in range(N):
            if start in visited:
                continue
            if start not in successors:
                continue
            component = [start]
            visited.add(start)
            curr = successors.get(start)
            while curr is not None and curr not in visited:
                component.append(curr)
                visited.add(curr)
                curr = successors.get(curr)
            components.append(component)

        print(f"    {len(components)} components, sizes: {[len(c) for c in components]}")

        if len(components) == 1 and len(components[0]) == 26:
            # Perfect! Single cycle of length 26
            cycle = components[0]
            R_base = list(cycle)  # R_base[i] = i-th element in cycle
            print(f"    Found R_base: {''.join(chr_idx(r) for r in R_base)}")

            # Verify
            if verify_rotor(R_base, groups, rotor_name):
                print(f"    VERIFIED!")
                return R_base
            else:
                print(f"    Verification failed")

    return None

def rotor_forward(rotor_base, x, pos):
    return (rotor_base[(x + pos) % N] - pos) % N

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def verify_rotor(rotor, groups, rotor_name):
    """Verify rotor against all groups where it's first."""
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}

    for group_key, group_data in relevant_groups.items():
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

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    print(f"Found {len(complete_perms)} complete permutations in {len(groups)} groups")

    rotors_found = {}

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n{'='*50}")
        print(f"=== Solving for rotor {rotor_name} ===")
        print('='*50)

        rotor = solve_with_shift_propagation(rotor_name, groups)
        if rotor:
            rotors_found[rotor_name] = rotor
            print(f"\n*** R{rotor_name}: {''.join(chr_idx(r) for r in rotor)} ***")

    if len(rotors_found) == 3:
        print("\n" + "="*50)
        print("=== ALL ROTORS FOUND! ===")
        print("="*50)
        for name in ['X', 'Y', 'Z']:
            print(f"R{name}: {''.join(chr_idx(r) for r in rotors_found[name])}")

if __name__ == "__main__":
    main()
