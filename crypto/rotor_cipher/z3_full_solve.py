#!/usr/bin/env python3
"""
Full Z3-based solver for the rotor cipher.

Uses the known plaintext-ciphertext pairs to set up constraints
and solve for the rotor wirings and reflector.
"""

import string
import numpy as np
from collections import defaultdict
import re
from z3 import *

ALPHA = string.ascii_uppercase
N = 26

def idx(c):
    return ord(c) - ord('A')

def chr_idx(i):
    return chr(ord('A') + i)

def parse_log(filename):
    days = []
    current_day = None

    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('Sample') or line.startswith('Begin'):
                continue

            if line[0].isdigit() and 'rotor:' in line:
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

    return days

def complete_involution(perm):
    perm = list(perm)
    changed = True
    while changed:
        changed = False
        for i in range(26):
            if perm[i] is not None:
                j = perm[i]
                if perm[j] is None:
                    perm[j] = i
                    changed = True
                elif perm[j] != i:
                    return None
    return perm

def build_inner_permutations(days):
    """Build inner permutations after removing plugboard"""
    result = []

    for day in days:
        plugboard = day['plugboard']
        pb_perm = list(range(N))
        for a, b in plugboard:
            ai, bi = idx(a), idx(b)
            pb_perm[ai] = bi
            pb_perm[bi] = ai

        perms = []

        for pos in range(6):
            perm = [None] * 26
            for msg, ct in day['messages']:
                p = pb_perm[idx(msg[pos])]
                c = pb_perm[idx(ct[pos])]
                if perm[p] is None:
                    perm[p] = c
            perms.append(perm)

        result.append({
            'day': day['day'],
            'rotor_order': day['rotor_order'],
            'setting': day['setting'],
            'perms': perms
        })

    return result

def z3_solve_simple():
    """
    Simplified Z3 solver focusing on the relationship between
    inner permutations at different positions.
    """
    print("=== Loading Data ===")
    days = parse_log('rotor_cipher.log')
    inner_perms = build_inner_permutations(days)

    # Create Z3 solver
    s = Solver()

    # Create variables for the three rotors
    # RX[i] = j means letter i maps to letter j in rotor X
    RX = [Int(f'RX_{i}') for i in range(N)]
    RY = [Int(f'RY_{i}') for i in range(N)]
    RZ = [Int(f'RZ_{i}') for i in range(N)]

    # Create variables for the reflector
    Ref = [Int(f'Ref_{i}') for i in range(N)]

    rotors = {'X': RX, 'Y': RY, 'Z': RZ}

    # Constraints: each rotor is a permutation (0-25, all distinct)
    for name, R in [('X', RX), ('Y', RY), ('Z', RZ), ('Ref', Ref)]:
        for i in range(N):
            s.add(R[i] >= 0)
            s.add(R[i] < N)
        s.add(Distinct(R))

    # Reflector is an involution: Ref[Ref[i]] = i
    for i in range(N):
        # This is tricky to express in Z3...
        # Instead, let's use a different approach
        pass

    # Actually, let's try a different formulation.
    # Instead of solving for the rotor wirings directly,
    # let's solve for the *inverse* rotors and use the permutation constraints.

    print("Z3 model with full permutation constraints is complex...")
    print("Let me try a more targeted approach.")

    return None

def matrix_based_solve():
    """
    Use the numpy-based cipher simulation to set up constraints.
    """
    print("=== Loading Data ===")
    days = parse_log('rotor_cipher.log')
    inner_perms = build_inner_permutations(days)

    # Collect complete permutations with their state info
    complete_perms = []
    for day_data in inner_perms:
        for pos in range(6):
            perm = complete_involution(day_data['perms'][pos])
            if perm is not None and None not in perm:
                r1_pos = (idx(day_data['setting'][0]) + 1 + pos) % N
                r2_pos = idx(day_data['setting'][1])
                r3_pos = idx(day_data['setting'][2])

                complete_perms.append({
                    'order': day_data['rotor_order'],
                    'r1_pos': r1_pos,
                    'r2_pos': r2_pos,
                    'r3_pos': r3_pos,
                    'perm': perm
                })

    print(f"Have {len(complete_perms)} complete permutations")

    # Each complete permutation is an involution.
    # The encryption is: M(x) = R1^(-1)(R2^(-1)(R3^(-1)(Ref(R3(R2(R1(x)))))))
    # where R_i is the rotor at its current position.

    # Key insight: we can solve this incrementally.
    # First, find the reflector fixed points.
    # Then, use the fixed point structure to deduce rotor constraints.

    # All permutations should have exactly 2 fixed points (reflector has 2 fixed points)
    fixed_points_list = []
    for cp in complete_perms:
        fixed = [i for i in range(N) if cp['perm'][i] == i]
        fixed_points_list.append(set(fixed))

    all_fixed = set()
    for fp in fixed_points_list:
        all_fixed.update(fp)

    print(f"All letters that appear as fixed points: {sorted(chr_idx(i) for i in all_fixed)}")

    return complete_perms

def search_reflector():
    """
    The reflector has 2 fixed points and 12 swap pairs.
    Total possibilities: C(26,2) * (24!/2^12/12!) = 325 * 316,234,143,225 = way too many

    But we can use constraints to narrow down.
    """
    days = parse_log('rotor_cipher.log')
    inner_perms = build_inner_permutations(days)

    # Collect fixed point pairs
    fixed_pairs = set()
    for day_data in inner_perms:
        for pos in range(6):
            perm = complete_involution(day_data['perms'][pos])
            if perm is not None and None not in perm:
                fixed = tuple(sorted(i for i in range(N) if perm[i] == i))
                if len(fixed) == 2:
                    fixed_pairs.add(fixed)

    print(f"Observed {len(fixed_pairs)} unique fixed point pairs")

    # The reflector fixed points (f1, f2) are the same across all observations.
    # Each observed (x1, x2) pair satisfies:
    # R(x1) = f1 or f2, and R(x2) = f1 or f2

    # If we can find the reflector fixed points, we can simplify the problem.

    # For now, let's try all C(26,2) = 325 possibilities for the reflector fixed points
    from itertools import combinations

    for f1, f2 in combinations(range(N), 2):
        # Check if this is consistent with all observations
        # Each observed fixed point pair (x1, x2) must map to {f1, f2} under R
        pass

    return fixed_pairs

def direct_search():
    """
    Try a direct search for the rotor wirings.

    Key simplification: Start with the sample encryption.
    Sample uses order [X, Y, Z], setting [O, J, B], and specific plugboard.

    For the first character:
    - Rotors step: X from O to P
    - T -> Z

    After plugboard (T, Z both unchanged), the inner transformation at
    positions (P, J, B) maps T to Z.
    """
    sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
    sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

    pb_perm = list(range(N))
    for a, b in sample_pb:
        ai, bi = idx(a), idx(b)
        pb_perm[ai] = bi
        pb_perm[bi] = ai

    # Build the inner permutation from sample
    # Position 0: X at P (15), Y at J (9), Z at B (1)
    print("Sample inner permutation at position 0 (X@P, Y@J, Z@B):")
    for i in range(len(sample_pt)):
        pt_inner = pb_perm[idx(sample_pt[i])]
        ct_inner = pb_perm[idx(sample_ct[i])]

        x_pos = (idx('O') + 1 + i) % N  # X position after stepping
        print(f"  Char {i}: X@{chr_idx(x_pos)}, {chr_idx(pt_inner)} -> {chr_idx(ct_inner)}")

    return None

if __name__ == "__main__":
    print("=== Matrix-based Analysis ===")
    complete_perms = matrix_based_solve()

    print("\n=== Reflector Search ===")
    fixed_pairs = search_reflector()

    print("\n=== Direct Search ===")
    direct_search()
