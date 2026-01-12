#!/usr/bin/env python3
"""
Solver exploiting the fixed point structure.

Key insight: The inner permutation M always has exactly 2 fixed points.
This means the reflector has 2 fixed points (12 pairs, not 13).

If M = R^(-1) @ Ref @ R where R is the combined rotor transformation,
and M has fixed points at x1, x2, then Ref has fixed points at R(x1), R(x2).

By tracking how fixed points change with rotor position, we can deduce the wiring.
"""

import string
import numpy as np
from collections import defaultdict
import re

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
    """Complete a partial involution"""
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

def get_fixed_points(perm):
    """Get fixed points of a permutation"""
    return [i for i in range(N) if perm[i] == i]

def analyze_fixed_points(days_data):
    """
    Analyze how fixed points change with rotor position.

    The reflector has 2 fixed points: f1, f2.
    At any position, M has fixed points at R^(-1)(f1), R^(-1)(f2)
    where R is the combined rotor forward transformation.

    So if we track fixed points across positions, we can deduce R's behavior.
    """
    inner_perms = build_inner_permutations(days_data)

    # Collect fixed points for each (order, r2_pos, r3_pos, r1_pos) tuple
    fixed_point_data = []

    for day_data in inner_perms:
        order = tuple(day_data['rotor_order'])
        setting = day_data['setting']

        for pos in range(6):
            perm = complete_involution(day_data['perms'][pos])
            if perm is None or None in perm:
                continue

            r1_pos = (idx(setting[0]) + 1 + pos) % N
            r2_pos = idx(setting[1])
            r3_pos = idx(setting[2])

            fixed = get_fixed_points(perm)

            fixed_point_data.append({
                'order': order,
                'r1_pos': r1_pos,
                'r2_pos': r2_pos,
                'r3_pos': r3_pos,
                'fixed': tuple(sorted(fixed)),
                'day': day_data['day'],
                'char_pos': pos
            })

    return fixed_point_data

def deduce_rotor_from_fixed_points(fixed_point_data):
    """
    Try to deduce rotor wirings from fixed point patterns.

    Key observations:
    1. Fixed points are R^(-1)(f1) and R^(-1)(f2) where f1, f2 are reflector fixed points
    2. As R1 steps, the fixed points shift in a predictable way

    If R1 at position p+1 is related to R1 at position p by a shift,
    and R2, R3 stay fixed, then the fixed points should shift predictably.
    """

    # Group by (order, r2_pos, r3_pos) to isolate the effect of r1
    by_inner_state = defaultdict(list)
    for fp in fixed_point_data:
        key = (fp['order'], fp['r2_pos'], fp['r3_pos'])
        by_inner_state[key].append((fp['r1_pos'], fp['fixed']))

    print("=== Fixed Point Patterns ===\n")

    for key, data in sorted(by_inner_state.items()):
        order, r2_pos, r3_pos = key
        data = sorted(data)

        print(f"Order {order}, R2@{chr_idx(r2_pos)}, R3@{chr_idx(r3_pos)}:")
        for r1_pos, fixed in data:
            fixed_str = ', '.join(chr_idx(f) for f in fixed)
            print(f"  R1@{chr_idx(r1_pos)}: fixed points = {{{fixed_str}}}")

        # Look for patterns as R1 changes
        if len(data) >= 2:
            print("  Pattern analysis:")
            for i in range(len(data) - 1):
                r1_pos1, fixed1 = data[i]
                r1_pos2, fixed2 = data[i + 1]

                if r1_pos2 == (r1_pos1 + 1) % N:
                    # Consecutive R1 positions
                    # How did the fixed points change?
                    f1_set = set(fixed1)
                    f2_set = set(fixed2)

                    # Check if they differ by a consistent shift
                    shifts = []
                    for f1 in fixed1:
                        for f2 in fixed2:
                            shifts.append((f2 - f1) % N)
                    print(f"    R1 {chr_idx(r1_pos1)}->{chr_idx(r1_pos2)}: fixed {set(chr_idx(f) for f in fixed1)} -> {set(chr_idx(f) for f in fixed2)}")

        print()

def find_reflector_fixed_points(fixed_point_data):
    """
    The reflector fixed points are constants.
    Each observed (fixed1, fixed2) pair is (R^(-1)(f1), R^(-1)(f2)).

    If we can find the reflector fixed points, we can then deduce R.
    """

    # Collect all observed fixed point pairs
    all_fixed = set()
    for fp in fixed_point_data:
        all_fixed.add(fp['fixed'])

    print(f"Observed {len(all_fixed)} unique fixed point pairs:")
    for fixed in sorted(all_fixed):
        print(f"  {{{chr_idx(fixed[0])}, {chr_idx(fixed[1])}}}")

    # The reflector fixed points (f1, f2) are related to all these by the rotor transformation
    # Since R cycles through all values, we should see various fixed point pairs

    # One approach: if the same fixed point pair appears in different contexts,
    # it means the rotor transformation was the same
    fixed_to_contexts = defaultdict(list)
    for fp in fixed_point_data:
        fixed_to_contexts[fp['fixed']].append({
            'order': fp['order'],
            'r1_pos': fp['r1_pos'],
            'r2_pos': fp['r2_pos'],
            'r3_pos': fp['r3_pos']
        })

    print("\nFixed point pair occurrences:")
    for fixed, contexts in sorted(fixed_to_contexts.items()):
        print(f"\n{{{chr_idx(fixed[0])}, {chr_idx(fixed[1])}}} occurs {len(contexts)} times:")
        for ctx in contexts:
            print(f"  {ctx['order']}, R1@{chr_idx(ctx['r1_pos'])}, R2@{chr_idx(ctx['r2_pos'])}, R3@{chr_idx(ctx['r3_pos'])}")

def main():
    print("=== Loading Data ===")
    days = parse_log('rotor_cipher.log')
    print(f"Loaded {len(days)} days of data")

    print("\n=== Analyzing Fixed Points ===")
    fp_data = analyze_fixed_points(days)
    print(f"Collected {len(fp_data)} fixed point observations")

    print("\n=== Deducing Rotor Structure ===")
    deduce_rotor_from_fixed_points(fp_data)

    print("\n=== Finding Reflector Fixed Points ===")
    find_reflector_fixed_points(fp_data)

if __name__ == "__main__":
    main()
