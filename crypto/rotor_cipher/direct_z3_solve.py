#!/usr/bin/env python3
"""
Direct Z3 solver using the relationship between consecutive permutations.

Key insight: For consecutive positions p and p+1 in the same group,
M(p+1) = D^(-1) @ M(p) @ D where D depends only on R0's wiring.

This gives us direct equations relating the rotor entries.
"""

import string
import re
from collections import defaultdict
from z3 import *
import sys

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

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    print(f"Found {len(complete_perms)} complete permutations")

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    # For each rotor, collect consecutive position pairs
    # Key insight: M(p+1) = D^(-1) @ M(p) @ D where D = R(p+1) @ R(p)^(-1)
    #
    # D(x) = R(p+1)(R(p)^(-1)(x))
    # Let y = R(p)^(-1)(x), so R(p)(y) = x
    # D(x) = R(p+1)(y)
    #
    # R(pos)(i) = (R_base[(i + pos) % 26] - pos) % 26
    # R(pos)^(-1)(j) = (R_inv[(j + pos) % 26] - pos) % 26
    #
    # So D(x):
    # y = (R_inv[(x + p) % 26] - p) % 26
    # D(x) = (R_base[(y + p + 1) % 26] - p - 1) % 26
    #      = (R_base[(R_inv[(x + p) % 26] - p + p + 1) % 26] - p - 1) % 26
    #      = (R_base[(R_inv[(x + p) % 26] + 1) % 26] - p - 1) % 26

    # Let's denote entry = (x + p) % 26
    # Then R_inv[entry] is the position j such that R_base[j] = entry (in some sense)
    # This is getting complex. Let me think about it differently.

    # Actually, I think the key is:
    # For R_base permutation, R(pos) as a function:
    # R(pos)(x) = (R_base[(x + pos) mod 26] - pos) mod 26
    # R(pos)^(-1)(y) = such that R(pos)(x) = y
    #   x + pos ≡ R_base^(-1)(y + pos) (mod 26)
    #   x ≡ R_base^(-1)(y + pos) - pos (mod 26)
    # So R(pos)^(-1)(y) = (R_inv[(y + pos) mod 26] - pos) mod 26 where R_inv is inverse of R_base

    # D(x) = R(p+1)(R(p)^(-1)(x))
    #      = R(p+1)((R_inv[(x + p) mod 26] - p) mod 26)
    # Let z = (R_inv[(x + p) mod 26] - p) mod 26
    # D(x) = (R_base[(z + p + 1) mod 26] - p - 1) mod 26
    #      = (R_base[((R_inv[(x + p) mod 26] - p) + p + 1) mod 26] - p - 1) mod 26
    #      = (R_base[(R_inv[(x + p) mod 26] + 1) mod 26] - p - 1) mod 26

    # Let a = (x + p) mod 26, so R_inv[a] gives the preimage
    # D(x) = (R_base[(R_inv[a] + 1) mod 26] - p - 1) mod 26

    # Now the key constraint: from M(p+1) = D^(-1) @ M(p) @ D
    # For each x: M(p+1)[x] = D^(-1)[M(p)[D[x]]]
    # Or: D[M(p+1)[x]] = M(p)[D[x]]

    # This is a constraint relating R_base entries.

    # Let me implement this constraint generation.

    print("\n=== Generating Z3 constraints from consecutive permutations ===")

    # Create Z3 variables for each rotor
    RX = [Int(f'RX_{i}') for i in range(N)]
    RY = [Int(f'RY_{i}') for i in range(N)]
    RZ = [Int(f'RZ_{i}') for i in range(N)]

    # Inverse permutations (derived)
    RX_inv = [Int(f'RXi_{i}') for i in range(N)]
    RY_inv = [Int(f'RYi_{i}') for i in range(N)]
    RZ_inv = [Int(f'RZi_{i}') for i in range(N)]

    solver = Solver()

    # Each rotor is a permutation
    for R in [RX, RY, RZ]:
        for i in range(N):
            solver.add(And(R[i] >= 0, R[i] < 26))
        solver.add(Distinct(R))

    for Ri in [RX_inv, RY_inv, RZ_inv]:
        for i in range(N):
            solver.add(And(Ri[i] >= 0, Ri[i] < 26))
        solver.add(Distinct(Ri))

    # Inverse relationship: R[R_inv[i]] = i and R_inv[R[i]] = i
    # But Z3 doesn't handle array indexing well. Let me encode it differently.

    # For each position i: R[R_inv[i]] = i
    # This means: if R_inv[i] = j, then R[j] = i
    # We can encode this with implications
    for i in range(N):
        for j in range(N):
            # If RX_inv[i] == j, then RX[j] == i
            solver.add(Implies(RX_inv[i] == j, RX[j] == i))
            solver.add(Implies(RY_inv[i] == j, RY[j] == i))
            solver.add(Implies(RZ_inv[i] == j, RZ[j] == i))

    # Now add constraints from consecutive permutations
    rotors = {'X': (RX, RX_inv), 'Y': (RY, RY_inv), 'Z': (RZ, RZ_inv)}

    num_constraints = 0

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        first_rotor = order[0]
        R_base, R_inv = rotors[first_rotor]

        # Sort by r1 position
        sorted_data = sorted(group_data, key=lambda x: x[0])

        for i in range(len(sorted_data) - 1):
            p, M_p, _ = sorted_data[i]
            q, M_q, _ = sorted_data[i + 1]

            if (q - p) % N != 1:
                continue  # Not consecutive

            # Constraint: D[M_q[x]] = M_p[D[x]] for all x
            # Where D(x) = (R_base[(R_inv[(x + p) mod 26] + 1) mod 26] - p - 1) mod 26

            for x in range(N):
                # Compute D(x) symbolically
                # entry = (x + p) % 26
                entry = (x + p) % N
                # D(x) = (R_base[(R_inv[entry] + 1) % 26] - p - 1) % 26

                # We need to handle the nested array access
                # D(x) = f(R_base, R_inv, x, p)

                # Since R_inv[entry] is a variable, we need to enumerate possibilities
                for r_inv_val in range(N):
                    # If R_inv[entry] == r_inv_val:
                    next_entry = (r_inv_val + 1) % N
                    # D_x = (R_base[next_entry] - p - 1) % 26

                    # Constraint: If R_inv[entry] == r_inv_val, then D[M_q[x]] = M_p[D[x]]
                    # D[M_q[x]] at input M_q[x]:
                    M_q_x = M_q[x]
                    entry_q = (M_q_x + p) % N

                    for r_inv_val_q in range(N):
                        # If R_inv[entry_q] == r_inv_val_q:
                        next_entry_q = (r_inv_val_q + 1) % N

                        # D[M_q[x]] = (R_base[next_entry_q] - p - 1) % 26
                        # D[x] = (R_base[next_entry] - p - 1) % 26
                        # M_p[D[x]] = M_p[(R_base[next_entry] - p - 1) % 26]

                        # Constraint: D[M_q[x]] = M_p[D[x]]
                        # (R_base[next_entry_q] - p - 1) % 26 = M_p[(R_base[next_entry] - p - 1) % 26]

                        # This requires another level of case analysis...
                        # This is getting too complex for direct Z3 encoding.
                        pass

                num_constraints += 1

    print(f"This approach is too complex with {num_constraints} base constraints")
    print("Switching to a simpler approach...")

    # Simpler approach: use the observed permutations to compute the "shift function"
    # D maps fixed points of M_p to fixed points of M_q
    # D maps each 2-cycle of M_p to a 2-cycle of M_q

    print("\n=== Using cycle structure to constrain rotors ===")

    # For each consecutive pair, D must conjugate M_p to M_q
    # This means D must map the cycle structure of M_p to that of M_q
    # Since both are involutions with 2 fixed points + 12 transpositions:
    # - D maps fixed(M_p) to fixed(M_q)
    # - D maps each transposition of M_p to a transposition of M_q

    # The number of such D is: 2! × 12! × 2^12 = way too many
    # But we can use the fact that the SAME R_base must work for all consecutive pairs

    # Let's compute what D must be for each pair and see if we can find a consistent R_base

    print("\n=== Computing D constraints for each rotor ===")

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n--- Rotor {rotor_name} ---")

        relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name}
        all_D_constraints = []

        for group_key, group_data in relevant_groups.items():
            order, r2, r3 = group_key
            sorted_data = sorted(group_data, key=lambda x: x[0])

            for i in range(len(sorted_data) - 1):
                p, M_p, fixed_p = sorted_data[i]
                q, M_q, fixed_q = sorted_data[i + 1]

                if (q - p) % N != 1:
                    continue

                # D must map fixed_p to fixed_q (either order)
                # And each 2-cycle (a, M_p[a]) to a 2-cycle in M_q

                # Get 2-cycles
                cycles_p = []
                seen = set()
                for a in range(N):
                    if a not in seen and M_p[a] != a:
                        cycles_p.append((a, M_p[a]))
                        seen.add(a)
                        seen.add(M_p[a])

                cycles_q = []
                seen = set()
                for a in range(N):
                    if a not in seen and M_q[a] != a:
                        cycles_q.append((a, M_q[a]))
                        seen.add(a)
                        seen.add(M_q[a])

                all_D_constraints.append({
                    'p': p, 'q': q,
                    'fixed_p': fixed_p, 'fixed_q': fixed_q,
                    'cycles_p': cycles_p, 'cycles_q': cycles_q,
                    'group': group_key
                })

        print(f"Found {len(all_D_constraints)} consecutive position pairs")

        if not all_D_constraints:
            continue

        # For each pair, compute the constraint on R_base
        # D(x) = (R_base[(R_inv[(x + p) % 26] + 1) % 26] - p - 1) % 26
        #
        # Let's simplify: define shift(a) = R_base[(R_inv[a] + 1) % 26] for a in 0..25
        # Then D(x) = (shift((x + p) % 26) - p - 1) % 26
        #
        # The shift function depends only on R_base (and R_inv = R_base^(-1))
        #
        # Constraint: D maps fixed_p[i] to fixed_q[j] for some j
        # (shift((fixed_p[i] + p) % 26) - p - 1) % 26 ∈ fixed_q

        # For the first constraint:
        c = all_D_constraints[0]
        p = c['p']
        f0, f1 = c['fixed_p']
        g0, g1 = c['fixed_q']

        # D(f0) ∈ {g0, g1} and D(f1) ∈ {g0, g1}
        # D(f0) = (shift((f0 + p) % 26) - p - 1) % 26
        # D(f1) = (shift((f1 + p) % 26) - p - 1) % 26

        entry0 = (f0 + p) % N
        entry1 = (f1 + p) % N

        # shift(entry0) = (D(f0) + p + 1) % 26 must give D(f0) ∈ {g0, g1}
        # So shift(entry0) ∈ {(g0 + p + 1) % 26, (g1 + p + 1) % 26}

        target0_a = (g0 + p + 1) % N  # If D(f0) = g0
        target0_b = (g1 + p + 1) % N  # If D(f0) = g1
        target1_a = (g1 + p + 1) % N  # If D(f1) = g1 (when D(f0) = g0)
        target1_b = (g0 + p + 1) % N  # If D(f1) = g0 (when D(f0) = g1)

        print(f"\nFirst constraint at p={chr_idx(p)}, q={chr_idx((p+1)%N)}:")
        print(f"  fixed_p = {[chr_idx(f) for f in c['fixed_p']]}")
        print(f"  fixed_q = {[chr_idx(f) for f in c['fixed_q']]}")
        print(f"  Option A: shift[{chr_idx(entry0)}]={chr_idx(target0_a)}, shift[{chr_idx(entry1)}]={chr_idx(target1_a)}")
        print(f"  Option B: shift[{chr_idx(entry0)}]={chr_idx(target0_b)}, shift[{chr_idx(entry1)}]={chr_idx(target1_b)}")

        # shift(a) = R_base[(R_inv[a] + 1) % 26]
        # If shift(a) = b, then R_base[(R_inv[a] + 1) % 26] = b
        # Let R_inv[a] = k, so R_base[k] = a and R_base[(k+1) % 26] = b

        # So constraint: there exists k such that R_base[k] = a and R_base[(k+1) % 26] = b
        # In other words: in R_base, the value b follows immediately after the value a (cyclically)

        # Let's collect all such constraints
        print("\n  In R_base, the following adjacency constraints apply:")
        for opt_name, (s0, s1) in [('A', (target0_a, target1_a)), ('B', (target0_b, target1_b))]:
            # shift[entry0] = s0 means: entry0 is followed by s0 in R_base
            # shift[entry1] = s1 means: entry1 is followed by s1 in R_base
            print(f"    Option {opt_name}: {chr_idx(entry0)} -> {chr_idx(s0)}, {chr_idx(entry1)} -> {chr_idx(s1)}")

if __name__ == "__main__":
    main()
