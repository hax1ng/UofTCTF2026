#!/usr/bin/env python3
"""
Check the specific bad pair in ZXY group.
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

# Our known RZ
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
    return complete, days

# Find the specific permutations
complete, days = parse_log()

# ZXY at (R, T) means r2=R=17, r3=T=19
# Z positions are: Y=24, Z=25, A=0, B=1, C=2, D=3

# Key format: (order, (z_pos, x_pos, y_pos)) = (('Z', 'X', 'Y'), (z, 17, 19))

key_Y = (('Z', 'X', 'Y'), (24, 17, 19))  # Z@Y
key_D = (('Z', 'X', 'Y'), (3, 17, 19))   # Z@D

print("Looking for ZXY states at x=R(17), y=T(19)")
print()

perm_Y = complete.get(key_Y)
perm_D = complete.get(key_D)

print(f"Perm at Z@Y (24): {'Found' if perm_Y else 'NOT FOUND'}")
print(f"Perm at Z@D (3): {'Found' if perm_D else 'NOT FOUND'}")

if perm_Y and perm_D:
    print()
    print(f"Perm_Y: {''.join(chr_idx(p) for p in perm_Y)}")
    print(f"Perm_D: {''.join(chr_idx(p) for p in perm_D)}")

    # Check if they're both valid involutions
    is_inv_Y = all(perm_Y[perm_Y[i]] == i for i in range(N))
    is_inv_D = all(perm_D[perm_D[i]] == i for i in range(N))
    fixed_Y = sum(1 for i in range(N) if perm_Y[i] == i)
    fixed_D = sum(1 for i in range(N) if perm_D[i] == i)

    print()
    print(f"Perm_Y: involution={is_inv_Y}, fixed={fixed_Y}")
    print(f"Perm_D: involution={is_inv_D}, fixed={fixed_D}")

    # Compute Inner for each
    Z_Y = rotor_forward_perm(RZ, 24)
    Z_Y_inv = compute_inverse(Z_Y)
    Inner_Y = compose(Z_Y, compose(perm_Y, Z_Y_inv))

    Z_D = rotor_forward_perm(RZ, 3)
    Z_D_inv = compute_inverse(Z_D)
    Inner_D = compose(Z_D, compose(perm_D, Z_D_inv))

    print()
    print(f"Inner_Y: {''.join(chr_idx(p) for p in Inner_Y)}")
    print(f"Inner_D: {''.join(chr_idx(p) for p in Inner_D)}")

    # Show the differences
    diffs = [(i, chr_idx(Inner_Y[i]), chr_idx(Inner_D[i])) for i in range(N) if Inner_Y[i] != Inner_D[i]]
    print()
    print(f"Differences ({len(diffs)}):")
    for i, y, d in diffs:
        print(f"  {chr_idx(i)}: {y} vs {d}")

# Find which day these came from
print("\n=== Source of these permutations ===")
for day in days:
    order = tuple(day['rotor_order'])
    if order != ('Z', 'X', 'Y'):
        continue
    setting = day['setting']
    if idx(setting[1]) != 17 or idx(setting[2]) != 19:
        continue

    print(f"\nDay {day['day']}: order={order}, setting={setting}")
    print(f"  Messages: {len(day['messages'])}")

    pb = list(range(N))
    for a, b in day['plugboard']:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    print(f"  Plugboard: {day['plugboard']}")

    for msg, ct in day['messages']:
        z_start = idx(setting[0]) + 1
        z_positions = [(z_start + i) % N for i in range(len(msg))]
        print(f"  Message length: {len(msg)}, Z positions: {min(z_positions)} to {max(z_positions)} ({[chr_idx(p) for p in sorted(set(z_positions))]})")
