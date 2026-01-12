#!/usr/bin/env python3
"""
Solver using adjacency constraints derived from the shift function.

Key insight: From consecutive permutations M_p and M_{p+1}, the conjugator D
is determined by a "shift" function where shift(a) = R_base[(R_inv[a] + 1) % 26].

If shift(a) = b, then in R_base, value b immediately follows value a (cyclically).

This gives us adjacency constraints: (a -> b) means R_base[k+1] = b when R_base[k] = a.
"""

import string
import re
from collections import defaultdict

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
    cycles = []
    seen = set()
    for a in range(N):
        if a not in seen and perm[a] != a:
            cycles.append((a, perm[a]))
            seen.add(a)
            seen.add(perm[a])
    return cycles

def collect_adjacency_constraints(rotor_name, groups):
    """
    Collect all adjacency constraints for a rotor from consecutive permutation pairs.

    Returns a list of (option_set, source_info) where option_set is a set of
    possible (a -> b) adjacency requirements (one of which must be true).
    """
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name}

    all_constraints = []

    for group_key, group_data in relevant_groups.items():
        order, r2, r3 = group_key
        sorted_data = sorted(group_data, key=lambda x: x[0])

        for i in range(len(sorted_data) - 1):
            p, M_p, fixed_p = sorted_data[i]
            q, M_q, fixed_q = sorted_data[i + 1]

            if (q - p) % N != 1:
                continue

            # D(x) = (shift((x + p) % 26) - p - 1) % 26
            # D must map fixed_p to fixed_q (bijectively, so 2 choices)

            f0, f1 = fixed_p
            g0, g1 = fixed_q

            entry0 = (f0 + p) % N
            entry1 = (f1 + p) % N

            # Option A: D(f0) = g0, D(f1) = g1
            # shift(entry0) = (g0 + p + 1) % 26
            # shift(entry1) = (g1 + p + 1) % 26
            target0_a = (g0 + p + 1) % N
            target1_a = (g1 + p + 1) % N

            # Option B: D(f0) = g1, D(f1) = g0
            target0_b = (g1 + p + 1) % N
            target1_b = (g0 + p + 1) % N

            # For each option, we get adjacency constraints: shift[entry] = target means entry -> target
            option_a = frozenset([(entry0, target0_a), (entry1, target1_a)])
            option_b = frozenset([(entry0, target0_b), (entry1, target1_b)])

            all_constraints.append((option_a, option_b, (p, q, group_key)))

    return all_constraints

def solve_adjacency_graph(constraints):
    """
    Given constraints where each constraint is (option_a, option_b),
    find assignments that satisfy all constraints and form a valid permutation.

    Each option is a set of (a, b) pairs meaning "b follows a in the permutation".

    A valid permutation as adjacency graph has exactly one outgoing edge from each vertex.
    """
    # Build a SAT-like solver
    # Variable: choice[i] = 0 (option_a) or 1 (option_b) for constraint i

    from itertools import product

    # For small number of constraints, try all combinations
    n = len(constraints)
    print(f"  Trying {2**n} combinations for {n} constraints...")

    if n > 20:
        print(f"  Too many constraints ({n}), using heuristic search")
        return heuristic_search(constraints)

    solutions = []

    for choice in product([0, 1], repeat=n):
        # Collect all adjacency edges for this choice
        edges = {}  # a -> b

        valid = True
        for i, c in enumerate(choice):
            option = constraints[i][c]  # option_a if c==0, option_b if c==1
            for a, b in option:
                if a in edges and edges[a] != b:
                    valid = False
                    break
                edges[a] = b
            if not valid:
                break

        if not valid:
            continue

        # Check if edges form a valid permutation (each node has exactly one successor)
        # and all 26 nodes are covered as sources
        if len(edges) < 26:
            continue  # Not all sources covered

        # Check for cycles and connectivity
        # A valid permutation as adjacency should form a single cycle of length 26
        # or multiple disjoint cycles that together cover all 26 elements

        # Actually, we want the permutation R_base such that R_base[k+1] follows R_base[k]
        # So the adjacency graph represents the "successor" relation in the permutation

        # Build the permutation from adjacency
        visited = set()
        cycles = []
        for start in range(N):
            if start not in edges or start in visited:
                continue
            cycle = [start]
            visited.add(start)
            current = edges[start]
            while current != start and current in edges and current not in visited:
                cycle.append(current)
                visited.add(current)
                current = edges[current]
            if current == start and len(cycle) > 0:
                cycles.append(cycle)

        # We need exactly one cycle of length 26
        if len(cycles) == 1 and len(cycles[0]) == 26:
            # Reconstruct R_base from the cycle
            cycle = cycles[0]
            R_base = [0] * N
            for i in range(N):
                R_base[i] = cycle[i]

            solutions.append((R_base, choice))
            print(f"  Found valid permutation!")

    return solutions

def heuristic_search(constraints):
    """
    Use constraint propagation and backtracking for larger constraint sets.
    """
    # Start with all possibilities open
    # For each constraint, we have two options
    # Propagate: if one option conflicts with known edges, eliminate it

    # Known edges: a -> b means shift[a] = b
    known = {}  # a -> set of possible b values (initially all 26)

    # Initialize: each position can go to any position
    for a in range(N):
        known[a] = set(range(N))

    # Add constraints
    constraint_options = []
    for option_a, option_b, info in constraints:
        constraint_options.append([option_a, option_b])

    def propagate():
        changed = True
        while changed:
            changed = False
            for i, options in enumerate(constraint_options):
                if len(options) == 0:
                    return False  # Contradiction

                new_options = []
                for option in options:
                    valid = True
                    for a, b in option:
                        if b not in known[a]:
                            valid = False
                            break
                    if valid:
                        new_options.append(option)

                if len(new_options) < len(options):
                    changed = True
                constraint_options[i] = new_options

                # If only one option left, fix those edges
                if len(new_options) == 1:
                    for a, b in new_options[0]:
                        if len(known[a]) > 1:
                            known[a] = {b}
                            changed = True
        return True

    if not propagate():
        print("  Contradiction during propagation")
        return []

    # Count remaining choices
    remaining = sum(1 for opts in constraint_options if len(opts) > 1)
    print(f"  After propagation: {remaining} constraints have multiple options")

    # If all determined, check if valid
    if remaining == 0:
        edges = {}
        for opts in constraint_options:
            for a, b in opts[0]:
                if a in edges and edges[a] != b:
                    print("  Contradiction in fixed edges")
                    return []
                edges[a] = b

        # Check for valid cycle
        # Similar to solve_adjacency_graph
        pass

    # Need backtracking for remaining
    # For now, just return empty
    return []

def verify_rotor(rotor, groups, rotor_name):
    """Verify rotor against all groups where it's first."""

    def rotor_forward(rotor_base, x, pos):
        return (rotor_base[(x + pos) % N] - pos) % N

    def compose(p1, p2):
        return [p1[p2[i]] for i in range(N)]

    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}

    for group_key, group_data in relevant_groups.items():
        # Compute Inner from first permutation
        r1_pos0, perm0, _ = group_data[0]
        R1_perm = [rotor_forward(rotor, x, r1_pos0) for x in range(N)]
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

        # Check other positions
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

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n=== Solving for rotor {rotor_name} ===")

        constraints = collect_adjacency_constraints(rotor_name, groups)
        print(f"Collected {len(constraints)} constraint pairs")

        if not constraints:
            print("No constraints available")
            continue

        # Print constraints
        for i, (opt_a, opt_b, (p, q, gk)) in enumerate(constraints[:5]):
            print(f"  Constraint {i}: p={chr_idx(p)}")
            print(f"    Option A: {[(chr_idx(a), chr_idx(b)) for a,b in opt_a]}")
            print(f"    Option B: {[(chr_idx(a), chr_idx(b)) for a,b in opt_b]}")

        solutions = solve_adjacency_graph(constraints)
        print(f"Found {len(solutions)} valid permutations")

        for rotor, choice in solutions:
            print(f"\n  R{rotor_name}: {''.join(chr_idx(r) for r in rotor)}")
            if verify_rotor(rotor, groups, rotor_name):
                print(f"  VERIFIED against all groups!")
            else:
                print(f"  Failed verification")

if __name__ == "__main__":
    main()
