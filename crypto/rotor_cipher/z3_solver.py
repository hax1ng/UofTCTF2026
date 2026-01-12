#!/usr/bin/env python3
"""
Z3-based solver for the Enigma-like rotor cipher.

The key insight is to formulate the problem as a constraint satisfaction problem
and let Z3 find the solution.

Variables:
- RX[i], RY[i], RZ[i]: rotor wirings (permutations of 0-25)
- Ref[i]: reflector (involution with 2 fixed points)

Constraints:
- Permutation constraints for rotors
- Involution constraint for reflector
- Encryption equations from known plaintext-ciphertext pairs
"""

import string
import re
from collections import defaultdict
from z3 import *
import sys

ALPHA = string.ascii_uppercase
N = 26

def idx(c: str) -> int:
    return ord(c) - ord('A')

def chr_idx(i: int) -> str:
    return chr(ord('A') + i)

def parse_log(filename: str):
    """Parse the rotor cipher log file."""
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
                    day_num = int(match.group(1))
                    rotor_order = [match.group(2), match.group(3), match.group(4)]
                    pb_str = match.group(5)
                    setting = [match.group(6), match.group(7), match.group(8)]
                    plugboard = list(re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str))

                    current_day = {
                        'day': day_num,
                        'rotor_order': rotor_order,
                        'plugboard': plugboard,
                        'setting': setting,
                        'messages': []
                    }
                    days.append(current_day)

            elif current_day is not None and 'msg:' in line:
                match = re.match(r"\s*(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
                if match:
                    msg = match.group(2)
                    ct = match.group(3)
                    current_day['messages'].append((msg, ct))

    return days, sample_pt, sample_ct

def build_constraints_data(days, sample_pt, sample_ct):
    """Build all encryption constraints."""
    constraints = []

    # Sample data
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = [i for i in range(N)]
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start = idx('O')
    y_pos = idx('J')
    z_pos = idx('B')

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        constraints.append({
            'pt_inner': pb[idx(sample_pt[i])],
            'ct_inner': pb[idx(sample_ct[i])],
            'order': ['X', 'Y', 'Z'],
            'positions': [x_pos, y_pos, z_pos]
        })

    # Daily data
    for day in days:
        order = day['rotor_order']
        setting = day['setting']
        plugboard = day['plugboard']

        pb = [i for i in range(N)]
        for a, b in plugboard:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                r2_pos = idx(setting[1])
                r3_pos = idx(setting[2])

                constraints.append({
                    'pt_inner': pb[idx(msg[pos])],
                    'ct_inner': pb[idx(ct[pos])],
                    'order': order,
                    'positions': [r1_pos, r2_pos, r3_pos]
                })

    return constraints

def create_z3_solver():
    """Create Z3 solver with rotor/reflector constraints."""
    print("Creating Z3 solver...")

    # Create integer variables for rotor wirings
    # RX[i] = output when input position is i
    RX = [Int(f'RX_{i}') for i in range(N)]
    RY = [Int(f'RY_{i}') for i in range(N)]
    RZ = [Int(f'RZ_{i}') for i in range(N)]
    Ref = [Int(f'Ref_{i}') for i in range(N)]

    solver = Solver()

    # Range constraints
    for i in range(N):
        solver.add(RX[i] >= 0, RX[i] < N)
        solver.add(RY[i] >= 0, RY[i] < N)
        solver.add(RZ[i] >= 0, RZ[i] < N)
        solver.add(Ref[i] >= 0, Ref[i] < N)

    # Permutation constraints (all different)
    solver.add(Distinct(RX))
    solver.add(Distinct(RY))
    solver.add(Distinct(RZ))
    solver.add(Distinct(Ref))

    # Reflector is involution: Ref[Ref[i]] == i
    for i in range(N):
        for j in range(N):
            solver.add(Implies(Ref[i] == j, Ref[j] == i))

    # Reflector has exactly 2 fixed points
    fixed_count = Sum([If(Ref[i] == i, 1, 0) for i in range(N)])
    solver.add(fixed_count == 2)

    return solver, {'X': RX, 'Y': RY, 'Z': RZ, 'Ref': Ref}

def add_encryption_constraint(solver, vars_dict, constraint):
    """
    Add a single encryption constraint.

    The encryption process:
    1. y = rotor_forward(R1, pos1, x)
    2. y = rotor_forward(R2, pos2, y)
    3. y = rotor_forward(R3, pos3, y)
    4. y = Ref[y]
    5. y = rotor_backward(R3, pos3, y)
    6. y = rotor_backward(R2, pos2, y)
    7. y = rotor_backward(R1, pos1, y)

    Where rotor_forward(R, p, x) = (R[(x+p) % N] - p) % N
    """
    order = constraint['order']
    positions = constraint['positions']
    pt = constraint['pt_inner']
    ct = constraint['ct_inner']

    rotors = {'X': vars_dict['X'], 'Y': vars_dict['Y'], 'Z': vars_dict['Z']}
    Ref = vars_dict['Ref']

    # Build chain of intermediate values
    # We need to express this as Z3 constraints

    # The problem: Z3 doesn't handle array indexing with symbolic indices well
    # We need to expand using If-Then-Else

    def select(arr, idx_expr):
        """Select arr[idx_expr] using ITE chain."""
        result = arr[0]
        for i in range(1, N):
            result = If(idx_expr == i, arr[i], result)
        return result

    def rotor_forward_z3(R, pos, x):
        """Z3 expression for rotor forward: (R[(x+pos) % N] - pos) % N"""
        entry = (x + pos) % N
        r_entry = select(R, entry)
        return (r_entry - pos) % N

    # For backward pass, we need inverse of rotor
    # rotor_backward(R, R_inv, pos, x) = (R_inv[(x+pos) % N] - pos) % N
    # But R_inv is defined implicitly by: R[R_inv[i]] = i

    # Alternative: express backward pass as finding y such that rotor_forward(R, pos, y) = x
    # This is harder to express in Z3

    # Let's use a different approach: create intermediate variables

    # Forward pass
    R1 = rotors[order[0]]
    R2 = rotors[order[1]]
    R3 = rotors[order[2]]
    p1, p2, p3 = positions

    # After R1 forward
    entry1 = (pt + p1) % N
    after_R1 = (select(R1, entry1) - p1) % N

    # After R2 forward
    entry2_expr = (after_R1 + p2) % N
    # This is problematic - after_R1 is symbolic

    # This approach won't work efficiently with Z3 for this problem size
    # The nested symbolic indexing creates exponential blow-up

    return None  # This approach won't work

def solve_with_direct_search():
    """
    Alternative: use the structure of the problem for a smarter search.

    Key insight: with 6000 constraints and 4*26 = 104 variables,
    the system is massively overdetermined. Any partial solution
    that satisfies a subset of constraints must satisfy all.

    Strategy:
    1. Use a small subset of constraints to prune the search space
    2. Verify against all constraints
    """
    pass

def main():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')
    print(f"Loaded {len(days)} days")

    print("\n=== Building Constraints ===")
    constraints = build_constraints_data(days, sample_pt, sample_ct)
    print(f"Built {len(constraints)} constraints")

    print("\nNote: Z3 with symbolic array indexing is too slow for this problem.")
    print("Need a smarter algebraic approach.")

if __name__ == "__main__":
    main()
