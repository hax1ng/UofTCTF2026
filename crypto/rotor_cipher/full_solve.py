#!/usr/bin/env python3
"""
Full solver for the Rotor Cipher challenge.

Key insight: We can solve for the rotors incrementally by exploiting the structure
of the cipher and the massive amount of known plaintext.
"""

import string
import numpy as np
from collections import defaultdict
import re
from itertools import permutations, product

ALPHA = string.ascii_uppercase
N = 26

def idx(c):
    return ord(c) - ord('A')

def chr_idx(i):
    return chr(ord('A') + i)

def apply_plugboard_perm(x, plugboard_pairs):
    """Apply plugboard as a permutation"""
    mapping = list(range(N))
    for a, b in plugboard_pairs:
        ai, bi = idx(a), idx(b)
        mapping[ai] = bi
        mapping[bi] = ai
    return mapping[x]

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

class RotorSimulator:
    """Simulate the rotor cipher with given wirings"""

    def __init__(self, RX_wiring, RY_wiring, RZ_wiring, Ref_pairs):
        self.rotors = {
            'X': [idx(c) for c in RX_wiring],
            'Y': [idx(c) for c in RY_wiring],
            'Z': [idx(c) for c in RZ_wiring]
        }
        # Compute inverses
        self.rotors_inv = {}
        for name, wiring in self.rotors.items():
            inv = [0] * N
            for i, w in enumerate(wiring):
                inv[w] = i
            self.rotors_inv[name] = inv

        # Reflector
        self.reflector = list(range(N))
        for a, b in Ref_pairs:
            ai, bi = idx(a), idx(b)
            self.reflector[ai] = bi
            self.reflector[bi] = ai

    def rotor_forward(self, name, x, pos):
        """Forward pass through rotor at position pos"""
        wiring = self.rotors[name]
        entry = (x + pos) % N
        exit = wiring[entry]
        return (exit - pos) % N

    def rotor_backward(self, name, x, pos):
        """Backward pass through rotor at position pos"""
        wiring_inv = self.rotors_inv[name]
        entry = (x + pos) % N
        exit = wiring_inv[entry]
        return (exit - pos) % N

    def encrypt_char(self, x, order, positions, plugboard_pairs):
        """Encrypt a single character"""
        # Plugboard
        pb = list(range(N))
        for a, b in plugboard_pairs:
            ai, bi = idx(a), idx(b)
            pb[ai] = bi
            pb[bi] = ai

        y = pb[x]

        # Forward through rotors
        for i, name in enumerate(order):
            y = self.rotor_forward(name, y, positions[i])

        # Reflector
        y = self.reflector[y]

        # Backward through rotors
        for i in range(len(order) - 1, -1, -1):
            name = order[i]
            y = self.rotor_backward(name, y, positions[i])

        # Plugboard
        y = pb[y]

        return y

    def get_inner_perm(self, order, positions):
        """Get the inner permutation (without plugboard)"""
        perm = []
        empty_pb = []  # No plugboard
        for x in range(N):
            perm.append(self.encrypt_char(x, order, positions, empty_pb))
        return perm

def test_simulator():
    """Test with placeholder wirings"""
    RX = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"
    RY = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
    RZ = "BDFHJLCPRTXVZNYEIWGAKMUSQO"
    Ref = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
           ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
           ('V','W')]

    sim = RotorSimulator(RX, RY, RZ, Ref)

    # Test encryption
    pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    order = ['X', 'Y', 'Z']
    positions = [idx('P'), idx('J'), idx('B')]  # After first rotation from O,J,B

    # Encrypt 'T'
    result = sim.encrypt_char(idx('T'), order, positions, pb)
    print(f"T -> {chr_idx(result)} (expected: Z with real rotors)")

    # Check inner permutation
    inner = sim.get_inner_perm(order, positions)
    print(f"Inner perm at {positions}: {perm_to_string(inner)}")

def perm_to_string(perm):
    return ''.join(chr_idx(p) for p in perm)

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
                elif perm[p] != c:
                    print(f"Contradiction!")
            perms.append(perm)

        result.append({
            'day': day['day'],
            'rotor_order': day['rotor_order'],
            'setting': day['setting'],
            'perms': perms
        })

    return result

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

def score_rotor_candidate(candidate, days_data, rotor_name, expected_inner_perms):
    """
    Score a rotor candidate based on how well it matches the observed data.
    Returns (score, violations) where higher score is better and violations is a list.
    """
    # This would require more complex simulation...
    pass

def differential_analysis(days_data):
    """
    Use differential analysis to constrain the rotor wirings.

    Key insight: For consecutive positions where only R1 changes,
    the ratio M_{p+1} @ M_p tells us about R1's structure.
    """
    inner_perms = build_inner_permutations(days_data)

    # Collect differential data for each rotor being the "first" rotor
    rotor_diffs = defaultdict(list)

    for day_data in inner_perms:
        order = day_data['rotor_order']
        first_rotor = order[0]
        setting = day_data['setting']

        for pos in range(5):
            p0 = complete_involution(day_data['perms'][pos])
            p1 = complete_involution(day_data['perms'][pos + 1])

            if p0 is None or p1 is None or None in p0 or None in p1:
                continue

            # M_{p+1} @ M_p (both are involutions, so this is the "ratio")
            # = M_{p+1} @ M_p^(-1) = M_{p+1} @ M_p
            diff = [p1[p0[i]] for i in range(N)]

            # The first rotor position
            r1_pos = (idx(setting[0]) + 1 + pos) % N

            rotor_diffs[first_rotor].append({
                'r1_pos': r1_pos,
                'diff': diff,
                'day': day_data['day'],
                'pos': pos
            })

    # Analyze differential patterns for each rotor
    for rotor_name, diffs in rotor_diffs.items():
        print(f"\n=== Rotor {rotor_name} as first rotor ===")
        print(f"Collected {len(diffs)} differential permutations")

        # Look for patterns in the differentials
        by_position = defaultdict(list)
        for d in diffs:
            by_position[d['r1_pos']].append(d['diff'])

        print(f"Position distribution: {sorted(by_position.keys())}")

def exhaustive_search_small():
    """
    Try to constrain the problem enough for an exhaustive search.

    Key observation: The reflector has 13 pairs from 26 letters.
    If we can determine some pairs of the reflector, we can narrow the search.
    """
    pass

def cycle_structure_analysis(days_data):
    """
    Analyze the cycle structure of the combined permutations.
    All should be involutions (only 2-cycles and fixed points).
    For Enigma-like ciphers, there should be no fixed points.
    """
    inner_perms = build_inner_permutations(days_data)

    for day_data in inner_perms:
        for pos, perm in enumerate(day_data['perms']):
            completed = complete_involution(perm)
            if completed is None or None in completed:
                continue

            # Check for fixed points
            fixed = [i for i in range(N) if completed[i] == i]
            if fixed:
                print(f"Day {day_data['day']} Pos {pos}: Fixed points at {[chr_idx(f) for f in fixed]}")

            # Compute 2-cycles
            cycles = []
            seen = set()
            for i in range(N):
                if i not in seen and completed[i] != i:
                    j = completed[i]
                    cycles.append((chr_idx(i), chr_idx(j)))
                    seen.add(i)
                    seen.add(j)

def main():
    print("=== Loading Data ===")
    days = parse_log('rotor_cipher.log')
    print(f"Loaded {len(days)} days of data")

    print("\n=== Testing Simulator ===")
    test_simulator()

    print("\n=== Differential Analysis ===")
    differential_analysis(days)

    print("\n=== Cycle Structure Analysis ===")
    cycle_structure_analysis(days)

if __name__ == "__main__":
    main()
