#!/usr/bin/env python3
"""
Find notch positions for all rotors by analyzing inconsistencies.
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

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

# Use the new RZ that was found with 0 errors
RZ_str = "OUZJTNRQCGMVBHPYDEXKFWISLA"
RZ = [idx(c) for c in RZ_str]

# Keep the RY that we had with 0 errors on Y-first
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()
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
    return days

def analyze_notch_for_rotor(days, rotor_name, known_rotor):
    """Find notch position for a rotor by analyzing inconsistencies."""
    print(f"\n=== Analyzing notch for rotor {rotor_name} ===")

    for day in days:
        order = tuple(day['rotor_order'])
        if order[0] != rotor_name:
            continue

        setting = day['setting']
        r0_start = idx(setting[0])
        r0_positions = [(r0_start + 1 + i) % N for i in range(6)]

        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        # Build permutations per r0 position
        by_r0_pos = defaultdict(dict)
        for msg, ct in day['messages']:
            for i in range(len(msg)):
                r0_pos = (r0_start + 1 + i) % N
                pt_after_pb = pb[idx(msg[i])]
                ct_after_pb = pb[idx(ct[i])]
                by_r0_pos[r0_pos][pt_after_pb] = ct_after_pb

        # Complete by symmetry
        for r0_pos in by_r0_pos:
            partial = by_r0_pos[r0_pos]
            to_add = {v: k for k, v in partial.items() if v not in partial}
            partial.update(to_add)

        complete_positions = [p for p in r0_positions if len(by_r0_pos[p]) == 26]
        if len(complete_positions) < 2:
            continue

        print(f"\nDay {day['day']}: order={order}, setting={setting}")
        print(f"  R0 positions: {[chr_idx(p) for p in r0_positions]}")
        print(f"  Complete: {[chr_idx(p) for p in complete_positions]}")

        # Check pairwise consistency using known rotor
        R = known_rotor
        for i, p1 in enumerate(complete_positions):
            perm1 = [by_r0_pos[p1][k] for k in range(N)]
            R_p1 = rotor_forward_perm(R, p1)
            R_p1_inv = compute_inverse(R_p1)
            Inner1 = compose(R_p1, compose(perm1, R_p1_inv))

            for p2 in complete_positions[i+1:]:
                perm2 = [by_r0_pos[p2][k] for k in range(N)]
                R_p2 = rotor_forward_perm(R, p2)
                R_p2_inv = compute_inverse(R_p2)
                Inner2 = compose(R_p2, compose(perm2, R_p2_inv))

                errors = sum(1 for a, b in zip(Inner1, Inner2) if a != b)
                if errors > 0:
                    # Notch is between consecutive positions
                    for j in range(len(r0_positions) - 1):
                        if r0_positions[j] == p1 and (p2 - p1) % N <= 5:
                            # Find which position(s) between p1 and p2 is the notch
                            for k in range(1, (p2 - p1) % N + 1):
                                notch_candidate = (p1 + k - 1) % N
                                if all((pos - p1) % N < (notch_candidate - p1 + 1) % N for pos in complete_positions if (pos - p1) % N < (p2 - p1) % N):
                                    pass  # More complex analysis needed
                    print(f"  {chr_idx(p1)} vs {chr_idx(p2)}: {errors} errors")
                    # Infer notch
                    if errors == 26:  # Complete mismatch -> notch between p1 and p2
                        between = [(p1 + k) % N for k in range(1, (p2 - p1) % N)]
                        print(f"    -> Notch likely between {chr_idx(p1)} and {chr_idx(p2)}")
                        for b in between:
                            if b in r0_positions:
                                continue  # b is in range, test against both sides
                        if len(between) == 1:
                            print(f"    -> Notch at {chr_idx(between[0])}")

if __name__ == "__main__":
    days = parse_log()

    # Check Y-first groups with known RY
    analyze_notch_for_rotor(days, 'Y', RY)

    # Check Z-first groups with new RZ
    analyze_notch_for_rotor(days, 'Z', RZ)
