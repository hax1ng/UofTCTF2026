#!/usr/bin/env python3
"""
Analyze the data to find rotor notch positions.

The cipher has odometer-style stepping:
- Rotor 0 always steps
- Rotor 1 steps when rotor 0 was at its notch
- Rotor 2 steps when rotor 1 was at its notch

For 6-char messages, if rotor 0 passes its notch during the message,
rotor 1 steps and corrupts our "Inner" assumption.

For each day/group, find which notch positions would make the data consistent.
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

RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

RZ_str = "MSXHRLPOAEKTZFNWBCVIDUGQJY"
RZ = [idx(c) for c in RZ_str]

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

def find_bad_pairs():
    """Find which pairs of rotor-0 positions give inconsistent Inner."""
    days = parse_log()

    # For each day, build complete permutations
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']

        # First rotor starts at setting[0], rotates before first char
        r0_start = idx(setting[0])

        # For 6-char messages, r0 takes positions r0_start+1 to r0_start+6
        r0_positions = [(r0_start + 1 + i) % N for i in range(6)]

        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        # Build permutation for each r0 position
        by_r0_pos = defaultdict(dict)
        for msg, ct in day['messages']:
            for i in range(len(msg)):
                r0_pos = (r0_start + 1 + i) % N
                pt_after_pb = pb[idx(msg[i])]
                ct_after_pb = pb[idx(ct[i])]
                by_r0_pos[r0_pos][pt_after_pb] = ct_after_pb

        # Complete permutations by symmetry
        for r0_pos in by_r0_pos:
            partial = by_r0_pos[r0_pos]
            to_add = {v: k for k, v in partial.items() if v not in partial}
            partial.update(to_add)

        # Check which positions have complete permutations
        complete_positions = [p for p in r0_positions if len(by_r0_pos[p]) == 26]

        if len(complete_positions) < 2:
            continue

        # Find pairs that DON'T match (potential notch crossing between them)
        print(f"\nDay {day['day']}: order={order}, setting={setting}")
        print(f"  R0 positions: {[chr_idx(p) for p in r0_positions]}")
        print(f"  Complete: {[chr_idx(p) for p in complete_positions]}")

        # Use known rotor if first rotor is Y or Z
        if order[0] == 'Y':
            R0 = RY
        elif order[0] == 'Z':
            R0 = RZ
        else:
            print("  (First rotor is X, skipping detailed analysis)")
            continue

        # Check consistency
        bad_pairs = []
        for i, p1 in enumerate(complete_positions):
            perm1 = [by_r0_pos[p1][k] for k in range(N)]
            R0_p1 = rotor_forward_perm(R0, p1)
            R0_p1_inv = compute_inverse(R0_p1)
            Inner1 = compose(R0_p1, compose(perm1, R0_p1_inv))

            for p2 in complete_positions[i+1:]:
                perm2 = [by_r0_pos[p2][k] for k in range(N)]
                R0_p2 = rotor_forward_perm(R0, p2)
                R0_p2_inv = compute_inverse(R0_p2)
                Inner2 = compose(R0_p2, compose(perm2, R0_p2_inv))

                errors = sum(1 for a, b in zip(Inner1, Inner2) if a != b)
                if errors > 0:
                    bad_pairs.append((p1, p2, errors))
                    print(f"  BAD: {chr_idx(p1)} vs {chr_idx(p2)}: {errors} errors")

        if not bad_pairs:
            print("  All pairs consistent!")
        else:
            # Infer notch position
            # Notch is between consecutive bad positions
            for p1, p2, _ in bad_pairs:
                # The notch is somewhere between p1 and p2 (in cyclic order)
                # If p1, p2 are adjacent in the message, notch is at p1
                if (p2 - p1) % N == 1:
                    print(f"  -> Notch likely at position {chr_idx(p1)} (for rotor {order[0]})")

if __name__ == "__main__":
    find_bad_pairs()
