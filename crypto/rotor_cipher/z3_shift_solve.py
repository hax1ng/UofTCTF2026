#!/usr/bin/env python3
"""
Z3-based solver using shift function constraints.

shift(a) = R_base[(R_inv[a] + 1) % 26]

From the conjugator relationship, we get constraints on shift.
Use Z3 to find R_base that satisfies all constraints.
"""

import string
import re
from collections import defaultdict
from z3 import *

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

def solve_rotor_z3(rotor_name, groups):
    """
    Use Z3 to solve for rotor wiring.

    Variables: R_base[0..25] - the rotor permutation
    Constraints from shift function and conjugator relationship.
    """
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name}

    # Collect all consecutive pair constraints
    consecutive_pairs = []
    for group_key, group_data in relevant_groups.items():
        order, r2, r3 = group_key
        sorted_data = sorted(group_data, key=lambda x: x[0])

        for i in range(len(sorted_data) - 1):
            p, M_p, _ = sorted_data[i]
            q, M_q, _ = sorted_data[i + 1]

            if (q - p) % N != 1:
                continue

            consecutive_pairs.append((p, M_p, M_q))

    if not consecutive_pairs:
        print(f"  No consecutive pairs for {rotor_name}")
        return None

    print(f"  Found {len(consecutive_pairs)} consecutive pairs")

    # Create Z3 solver
    solver = Solver()

    # R_base[i] = j means position i in rotor has value j
    R_base = [Int(f'R_{i}') for i in range(N)]

    # Constraints: R_base is a permutation
    for i in range(N):
        solver.add(And(R_base[i] >= 0, R_base[i] < 26))
    solver.add(Distinct(R_base))

    # R_inv[j] = i means value j is at position i
    # We don't create R_inv explicitly; instead encode shift directly

    # shift(a) = R_base[(R_inv[a] + 1) % 26]
    # This means: if R_base[k] = a, then shift(a) = R_base[(k+1) % 26]

    # For each consecutive pair (p, M_p, M_q):
    # The conjugator D satisfies M_q[x] = D^(-1)[M_p[D[x]]]
    # D(x) = (shift((x + p) % 26) - p - 1) % 26

    # For the conjugator to map M_p to M_q:
    # 1. D maps fixed points of M_p to fixed points of M_q
    # 2. D maps each 2-cycle of M_p to a 2-cycle of M_q

    for pair_idx, (p, M_p, M_q) in enumerate(consecutive_pairs):
        fixed_p = [i for i in range(N) if M_p[i] == i]
        fixed_q = [i for i in range(N) if M_q[i] == i]
        cycles_p = get_cycles(M_p)
        cycles_q = get_cycles(M_q)

        # We need to express: D(fixed_p[i]) ∈ fixed_q for each i
        # And D(a), D(M_p[a]) must form a 2-cycle in M_q for each cycle (a, M_p[a])

        # D(x) depends on shift((x + p) % 26)
        # shift(entry) where entry = (x + p) % 26

        # Let's create auxiliary variables for shift
        # Actually, shift(a) is determined by R_base:
        # shift(a) = R_base[(R_inv[a] + 1) % 26]
        # = R_base[k+1] where R_base[k] = a

        # To express this in Z3, we need to handle array indexing
        # Approach: for each a, shift[a] = R_base[k+1] where R_base[k] = a

        # Create shift variables
        shift = [Int(f'shift_{pair_idx}_{a}') for a in range(N)]

        for a in range(N):
            solver.add(And(shift[a] >= 0, shift[a] < 26))

            # shift[a] = R_base[(k+1) % 26] where R_base[k] = a
            # i.e., for each k: if R_base[k] == a, then shift[a] == R_base[(k+1) % 26]
            for k in range(N):
                next_k = (k + 1) % N
                solver.add(Implies(R_base[k] == a, shift[a] == R_base[next_k]))

        # Now express D(x) using shift
        # D(x) = (shift[(x + p) % 26] - p - 1) % 26

        # D variables for this pair
        D = [Int(f'D_{pair_idx}_{x}') for x in range(N)]

        for x in range(N):
            entry = (x + p) % N
            # D[x] = (shift[entry] - p - 1) % 26
            # Since shift[entry] is an Int, we need to handle modular arithmetic
            solver.add(D[x] == (shift[entry] - p - 1) % N)
            solver.add(And(D[x] >= 0, D[x] < 26))

        # D must be a bijection
        solver.add(Distinct(D))

        # Constraint 1: D maps fixed points
        # D(fixed_p[0]) and D(fixed_p[1]) must be in fixed_q
        for f_p in fixed_p:
            solver.add(Or(D[f_p] == fixed_q[0], D[f_p] == fixed_q[1]))

        # Constraint 2: D maps cycles
        # For each cycle (a, b) in M_p, (D[a], D[b]) must be a cycle in M_q
        # i.e., M_q[D[a]] == D[b] and M_q[D[b]] == D[a]
        for (a, b) in cycles_p:
            # D[a] and D[b] must be swapped by M_q
            # M_q is a fixed permutation, so we can enumerate
            # M_q[D[a]] == D[b]
            # This requires D[a] to be some c such that M_q[c] == D[b]

            # For each possible value c of D[a]:
            # If D[a] == c, then D[b] == M_q[c]
            for c in range(N):
                solver.add(Implies(D[a] == c, D[b] == M_q[c]))

    print(f"  Solving Z3 constraints...")
    set_option(timeout=60000)  # 60 second timeout

    if solver.check() == sat:
        m = solver.model()
        rotor = [m.evaluate(R_base[i]).as_long() for i in range(N)]
        print(f"  Found solution: {''.join(chr_idx(r) for r in rotor)}")
        return rotor
    else:
        print(f"  No solution found")
        return None

def rotor_forward(rotor_base, x, pos):
    return (rotor_base[(x + pos) % N] - pos) % N

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def verify_rotor(rotor, groups, rotor_name):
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
        print(f"Solving for rotor {rotor_name}")
        print('='*50)

        rotor = solve_rotor_z3(rotor_name, groups)
        if rotor:
            if verify_rotor(rotor, groups, rotor_name):
                print(f"  VERIFIED!")
                rotors_found[rotor_name] = rotor
            else:
                print(f"  Verification FAILED")

    if len(rotors_found) == 3:
        print("\n" + "="*50)
        print("ALL ROTORS FOUND!")
        print("="*50)
        for name in ['X', 'Y', 'Z']:
            print(f"R{name}: {''.join(chr_idx(r) for r in rotors_found[name])}")

if __name__ == "__main__":
    main()
