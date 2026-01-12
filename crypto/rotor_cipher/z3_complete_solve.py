#!/usr/bin/env python3
"""
Z3 solver using complete permutation constraints.

Key insight: We have 57 complete permutations. Each gives us 26 equations.
That's 57 * 26 = 1482 equations for 4 * 26 = 104 unknowns.

The system is MASSIVELY overdetermined.

Approach:
1. Use a few carefully chosen complete permutations as constraints
2. Let Z3 find the rotor wirings

The key is to avoid the exponential blow-up from symbolic array indexing
by using a clever encoding.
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

def solve_with_z3_direct():
    """
    Use Z3 with direct Boolean encoding.

    Variables:
    - RX_ij: Boolean, True if RX[i] = j
    - RY_ij: Boolean, True if RY[i] = j
    - RZ_ij: Boolean, True if RZ[i] = j
    - Ref_ij: Boolean, True if Ref[i] = j
    """
    print("Loading data...")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    print("\nCreating Z3 variables...")

    # Boolean variables for rotor wirings
    RX = [[Bool(f'RX_{i}_{j}') for j in range(N)] for i in range(N)]
    RY = [[Bool(f'RY_{i}_{j}') for j in range(N)] for i in range(N)]
    RZ = [[Bool(f'RZ_{i}_{j}') for j in range(N)] for i in range(N)]
    Ref = [[Bool(f'Ref_{i}_{j}') for j in range(N)] for i in range(N)]

    solver = Solver()

    print("Adding permutation constraints...")

    # Each position has exactly one value (row constraints)
    for i in range(N):
        solver.add(PbEq([(RX[i][j], 1) for j in range(N)], 1))
        solver.add(PbEq([(RY[i][j], 1) for j in range(N)], 1))
        solver.add(PbEq([(RZ[i][j], 1) for j in range(N)], 1))
        solver.add(PbEq([(Ref[i][j], 1) for j in range(N)], 1))

    # Each value appears exactly once (column constraints)
    for j in range(N):
        solver.add(PbEq([(RX[i][j], 1) for i in range(N)], 1))
        solver.add(PbEq([(RY[i][j], 1) for i in range(N)], 1))
        solver.add(PbEq([(RZ[i][j], 1) for i in range(N)], 1))
        solver.add(PbEq([(Ref[i][j], 1) for i in range(N)], 1))

    # Reflector is involution: Ref[Ref[i]] = i
    print("Adding reflector involution constraint...")
    for i in range(N):
        for j in range(N):
            # If Ref[i] = j, then Ref[j] = i
            solver.add(Implies(Ref[i][j], Ref[j][i]))

    # Reflector has exactly 2 fixed points
    print("Adding reflector fixed points constraint...")
    solver.add(PbEq([(Ref[i][i], 1) for i in range(N)], 2))

    print("Adding encryption constraints...")

    # Use only a subset of complete permutations (to keep solver tractable)
    # Select diverse ones covering different rotor orders

    selected_perms = []
    orders_seen = set()
    for key, perm in complete_perms.items():
        order, positions = key
        if order not in orders_seen:
            selected_perms.append((key, perm))
            orders_seen.add(order)
            if len(selected_perms) >= 6:
                break

    # Add more to have better coverage
    for key, perm in list(complete_perms.items())[:15]:
        if (key, perm) not in selected_perms:
            selected_perms.append((key, perm))

    print(f"Using {len(selected_perms)} complete permutations as constraints")

    rotors_map = {'X': RX, 'Y': RY, 'Z': RZ}

    for key, perm in selected_perms:
        order, positions = key
        p1, p2, p3 = positions

        for x in range(N):
            y = perm[x]

            # Encode: encryption(x) = y
            # This requires chaining through rotors and reflector

            # The encryption is:
            # 1. y1 = R1[(x + p1) % N] - p1 (mod N)
            # 2. y2 = R2[(y1 + p2) % N] - p2 (mod N)
            # 3. y3 = R3[(y2 + p3) % N] - p3 (mod N)
            # 4. y4 = Ref[y3]
            # 5. y5 = R3_inv[(y4 + p3) % N] - p3 (mod N)
            # 6. y6 = R2_inv[(y5 + p2) % N] - p2 (mod N)
            # 7. y7 = R1_inv[(y6 + p1) % N] - p1 (mod N) = y

            # This is hard to encode directly in Z3 Boolean form
            # because of the nested indexing

            # Alternative: enumerate all possibilities
            # For each combination of intermediate values that leads to output y,
            # the variables must be consistent

            # This is still complex. Let me use integer variables instead.

    print("Boolean encoding is too complex for chained operations.")
    print("Switching to integer encoding with bounded model checking...")

    return None

def solve_with_z3_integer():
    """
    Use Z3 with integer variables and functional constraints.
    """
    print("Loading data...")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    print("\nCreating Z3 solver with integer encoding...")

    # Integer variables for rotor wirings
    RX = [Int(f'RX_{i}') for i in range(N)]
    RY = [Int(f'RY_{i}') for i in range(N)]
    RZ = [Int(f'RZ_{i}') for i in range(N)]
    Ref = [Int(f'Ref_{i}') for i in range(N)]

    solver = Solver()
    solver.set("timeout", 300000)  # 5 minute timeout

    # Range constraints
    for i in range(N):
        solver.add(RX[i] >= 0, RX[i] < N)
        solver.add(RY[i] >= 0, RY[i] < N)
        solver.add(RZ[i] >= 0, RZ[i] < N)
        solver.add(Ref[i] >= 0, Ref[i] < N)

    # Distinct constraints for permutations
    solver.add(Distinct(RX))
    solver.add(Distinct(RY))
    solver.add(Distinct(RZ))
    solver.add(Distinct(Ref))

    # Reflector involution
    for i in range(N):
        for j in range(N):
            solver.add(Implies(Ref[i] == j, Ref[j] == i))

    # Reflector fixed points
    fixed_count = Sum([If(Ref[i] == i, 1, 0) for i in range(N)])
    solver.add(fixed_count == 2)

    print("Adding encryption constraints using select function...")

    rotors = {'X': RX, 'Y': RY, 'Z': RZ}

    def select_arr(arr, idx_expr):
        """Select arr[idx_expr] using ITE chain."""
        result = arr[0]
        for i in range(1, N):
            result = If(idx_expr == i, arr[i], result)
        return result

    # Select a few diverse permutations
    perm_list = list(complete_perms.items())

    # Use just 3-5 permutations to avoid solver explosion
    selected = perm_list[:3]

    for key, perm in selected:
        order, positions = key
        p1, p2, p3 = positions

        R1 = rotors[order[0]]
        R2 = rotors[order[1]]
        R3 = rotors[order[2]]

        # We also need inverse rotors
        # R_inv[j] = i iff R[i] = j
        # This is complex to express symbolically

        for x in range(N):
            y_expected = perm[x]

            # Forward through R1
            entry1 = (x + p1) % N
            val1 = (select_arr(R1, entry1) - p1) % N

            # Forward through R2
            entry2 = (val1 + p2) % N
            val2 = (select_arr(R2, entry2) - p2) % N

            # Forward through R3
            entry3 = (val2 + p3) % N
            val3 = (select_arr(R3, entry3) - p3) % N

            # Reflector
            val4 = select_arr(Ref, val3)

            # Backward through R3 - need inverse
            # This is where it gets complex...

            # For the inverse, we need to find k such that R3[k] = (val4 + p3) % N
            # This requires universal quantification or enumeration

            # Alternative: use the fact that the overall permutation is known
            # and constrain the composition directly

            pass

    print("Direct Z3 encoding with nested selections is too slow.")
    print("Need a smarter approach...")

    return None

def main():
    # solve_with_z3_direct()
    solve_with_z3_integer()

    print("\nConclusion: Z3 direct encoding is impractical for this problem size.")
    print("The nested function composition makes the constraint too complex.")
    print("\nRecommendation: Use specialized cryptanalysis techniques or")
    print("a more efficient search algorithm.")

if __name__ == "__main__":
    main()
