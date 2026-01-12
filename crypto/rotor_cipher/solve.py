#!/usr/bin/env python3
"""
Rotor Cipher Solver

The cipher is Enigma-like with:
- 3 rotors (RX, RY, RZ) with unknown wirings
- 1 reflector (Ref) with unknown wiring
- Known plugboard, rotor order, and initial settings per day

Key insight: Within a single day, assuming no turnover of the second rotor,
only the first rotor's position changes. This constrains the rotor wirings.
"""

import string
import numpy as np
from collections import defaultdict
import re
from itertools import permutations, combinations

ALPHA = string.ascii_uppercase
N = 26

def idx(c):
    return ord(c) - ord('A')

def chr_idx(i):
    return chr(ord('A') + i)

def apply_plugboard(c, plugboard):
    """Apply plugboard substitution"""
    for a, b in plugboard:
        if c == a:
            return b
        if c == b:
            return a
    return c

def apply_plugboard_str(s, plugboard):
    return ''.join(apply_plugboard(c, plugboard) for c in s)

def parse_log(filename):
    """Parse the log file into structured data"""
    days = []
    current_day = None

    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('Sample') or line.startswith('Begin'):
                continue

            # Day header line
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

def build_inner_permutations(days):
    """
    For each day and each character position, build the inner permutation
    (after removing plugboard effects).
    """
    result = []

    for day in days:
        plugboard = day['plugboard']
        perms = []

        for pos in range(6):
            perm = [None] * 26
            for msg, ct in day['messages']:
                p = idx(apply_plugboard(msg[pos], plugboard))
                c = idx(apply_plugboard(ct[pos], plugboard))
                if perm[p] is None:
                    perm[p] = c
                elif perm[p] != c:
                    print(f"Contradiction on day {day['day']} pos {pos}!")
            perms.append(perm)

        result.append({
            'day': day['day'],
            'rotor_order': day['rotor_order'],
            'setting': day['setting'],
            'perms': perms
        })

    return result

def perm_to_string(perm):
    """Convert a permutation array to a string"""
    return ''.join(chr_idx(p) if p is not None else '?' for p in perm)

def complete_permutation(perm):
    """Try to complete a partial permutation (involution)"""
    # Since the encryption is an involution, if perm[a] = b, then perm[b] = a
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
                    return None  # Not an involution

    return perm

def shift_perm(perm, k):
    """Shift a permutation by k positions"""
    # new_perm(x) = perm((x + k) mod 26) - k mod 26
    result = [None] * 26
    for x in range(26):
        if perm[(x + k) % 26] is not None:
            result[x] = (perm[(x + k) % 26] - k) % 26
    return result

def rotor_forward(perm, pos):
    """Apply rotor in forward direction at given position"""
    # Input i goes to output perm[(i + pos) mod 26] with position adjustment
    # Actually, let me trace through the code more carefully
    pass

def analyze_consecutive_perms(perms, setting):
    """
    Analyze consecutive permutations within a day.
    If no turnover, the difference between consecutive perms
    reveals information about the first rotor.
    """
    first_rotor_start = idx(setting[0])

    for i in range(len(perms) - 1):
        p0 = complete_permutation(perms[i])
        p1 = complete_permutation(perms[i + 1])

        if p0 is None or p1 is None:
            continue

        # At position i, first rotor is at (first_rotor_start + 1 + i) mod 26
        # At position i+1, first rotor is at (first_rotor_start + 2 + i) mod 26

        # The difference between p0 and p1 should relate to the rotor wiring
        # shifted by one position

def find_turnover_position(perms, day_data):
    """
    Try to detect if there's a turnover in the 6 characters.
    If there is, the permutation pattern will be disrupted.
    """
    # Complete all permutations
    completed = [complete_permutation(p) for p in perms]

    # Check which are valid
    valid = [p is not None for p in completed]
    print(f"  Day {day_data['day']}: Valid perms: {valid}")

    # If all valid, check for consistency with single rotor stepping
    if all(valid):
        # The relationship between consecutive perms should be consistent
        pass

def search_rotor_wiring():
    """
    Try to find rotor wirings that are consistent with all observations.
    This is a constraint satisfaction problem.
    """
    pass

class RotorSolver:
    def __init__(self, days_data):
        self.days_data = days_data
        self.inner_perms = build_inner_permutations(days_data)

    def get_complete_perms(self):
        """Get all complete permutations"""
        result = []
        for day_data in self.inner_perms:
            for pos, perm in enumerate(day_data['perms']):
                completed = complete_permutation(perm)
                if completed is not None and None not in completed:
                    result.append({
                        'day': day_data['day'],
                        'pos': pos,
                        'order': day_data['rotor_order'],
                        'setting': day_data['setting'],
                        'perm': completed
                    })
        return result

    def analyze_same_order_days(self):
        """
        For days with the same rotor order, the permutations should share
        the same underlying rotor structure, just at different positions.
        """
        by_order = defaultdict(list)
        for day_data in self.inner_perms:
            order_key = tuple(day_data['rotor_order'])
            by_order[order_key].append(day_data)

        for order, days_list in by_order.items():
            print(f"\nOrder {order}:")
            for day_data in days_list:
                print(f"  Day {day_data['day']}: setting={day_data['setting']}")
                for pos, perm in enumerate(day_data['perms']):
                    completed = complete_permutation(perm)
                    if completed is not None and None not in completed:
                        # First rotor position after stepping
                        r1_pos = (idx(day_data['setting'][0]) + 1 + pos) % 26
                        r2_pos = idx(day_data['setting'][1])
                        r3_pos = idx(day_data['setting'][2])
                        print(f"    Pos {pos}: R1@{chr_idx(r1_pos)}, R2@{chr_idx(r2_pos)}, R3@{chr_idx(r3_pos)}")
                        print(f"      Perm: {perm_to_string(completed)}")

    def compute_rotor_constraints(self):
        """
        Key insight: If we have two permutations P1 and P2 where only the
        first rotor position differs by 1, we can derive constraints on
        the first rotor's wiring.

        Let M = R1^(-1) @ Inner @ R1 where Inner involves R2, R3, and Ref.
        If R1 shifts by 1 position:
        M' = shift(R1)^(-1) @ Inner @ shift(R1)
           = shift^(-1) @ R1^(-1) @ shift @ Inner @ shift^(-1) @ R1 @ shift
        """
        pass

def verify_with_known_wiring(days_data):
    """
    Verify our understanding by testing with the placeholder wiring.
    """
    # Placeholder rotors (from the code)
    RX = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"
    RY = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
    RZ = "BDFHJLCPRTXVZNYEIWGAKMUSQO"

    # Reflector as dict
    ref_pairs = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
                 ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
                 ('V','W')]
    ref = {}
    for a, b in ref_pairs:
        ref[a] = b
        ref[b] = a

    def rotor_at_pos(rotor_str, pos):
        """Get rotor permutation at given position"""
        perm = [None] * 26
        for i in range(26):
            in_idx = (i + pos) % 26
            out_val = (idx(rotor_str[in_idx]) + pos) % 26
            # Wait, this is wrong. Let me re-read the code.
            pass

    # Actually, let me just use the original code directly
    print("Verification would require running the original cipher code.")

def z3_solve():
    """Use Z3 SMT solver to find rotor wirings"""
    # Placeholder for Z3-based solving
    pass

def differential_attack(days_data):
    """
    Use differential cryptanalysis approach:
    When only the first rotor steps, the change in the permutation
    reveals information about the first rotor's wiring.
    """
    inner_perms = build_inner_permutations(days_data)

    for day_data in inner_perms:
        print(f"\n=== Day {day_data['day']} ===")
        print(f"Order: {day_data['rotor_order']}, Setting: {day_data['setting']}")

        # Get consecutive complete permutations
        for pos in range(5):
            p0 = complete_permutation(day_data['perms'][pos])
            p1 = complete_permutation(day_data['perms'][pos + 1])

            if p0 is None or p1 is None or None in p0 or None in p1:
                continue

            # Compute the "differential" permutation: p1^(-1) @ p0
            # This should relate to the first rotor's internal structure
            p0_inv = [0] * 26
            for i in range(26):
                p0_inv[p0[i]] = i

            diff = [p1[p0_inv[i]] for i in range(26)]
            print(f"  Pos {pos}->{pos+1}: diff = {perm_to_string(diff)}")

            # The identity permutation would mean no change
            # Deviations from identity reveal rotor structure

if __name__ == "__main__":
    days = parse_log('rotor_cipher.log')
    print(f"Parsed {len(days)} days of data")

    solver = RotorSolver(days)

    # Get all complete permutations
    complete_perms = solver.get_complete_perms()
    print(f"\nFound {len(complete_perms)} complete permutations")

    # Analyze by rotor order
    print("\n=== Analysis by Rotor Order ===")
    solver.analyze_same_order_days()

    # Differential attack
    print("\n=== Differential Analysis ===")
    differential_attack(days)
