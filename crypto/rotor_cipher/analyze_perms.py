#!/usr/bin/env python3
"""
Analyze complete permutations to understand the structure better.
"""

import string
import re
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

Z_NOTCH = 2  # Position C

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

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

def is_z_corrupted(order, r0_start, pos_in_msg):
    if order[0] != 'Z':
        return False
    for i in range(pos_in_msg + 1):
        z_pos_before_step = (r0_start + i) % N
        if z_pos_before_step == Z_NOTCH:
            if pos_in_msg >= i:
                return True
    return False

def build_complete_perms():
    days = parse_log()
    by_state = defaultdict(dict)

    # Add sample data
    sample_pb_list = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb_list: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = idx(setting[0])

        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                if is_z_corrupted(order, r0_start, pos_in_msg):
                    continue

                r0_pos = (r0_start + 1 + pos_in_msg) % N
                r1_pos = idx(setting[1])
                r2_pos = idx(setting[2])
                key = (order, (r0_pos, r1_pos, r2_pos))
                by_state[key][pb[idx(msg[pos_in_msg])]] = pb[idx(ct[pos_in_msg])]

    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]

    return complete

complete_perms = build_complete_perms()

print(f"Total complete permutations: {len(complete_perms)}")
print()

# Group by order
by_order = defaultdict(list)
for key, perm in complete_perms.items():
    order, positions = key
    by_order[order].append((positions, perm))

for order in sorted(by_order.keys()):
    items = by_order[order]
    print(f"{order}: {len(items)} complete permutations")

    # Group by (r1, r2) - same second and third rotor positions
    by_r1r2 = defaultdict(list)
    for positions, perm in items:
        by_r1r2[(positions[1], positions[2])].append((positions[0], perm))

    for (r1, r2), sub_items in sorted(by_r1r2.items()):
        r0_positions = [p[0] for p in sub_items]
        print(f"  At ({chr_idx(r1)},{chr_idx(r2)}): {len(sub_items)} perms at R0 positions: {sorted([chr_idx(p) for p in r0_positions])}")

# Focus on XYZ order for sample-based analysis
print("\n=== XYZ permutations at (J, B) - same as sample ===")
xyz_at_jb = [(p, perm) for (order, p), perm in complete_perms.items()
             if order == ('X', 'Y', 'Z') and p[1] == idx('J') and p[2] == idx('B')]

print(f"Found {len(xyz_at_jb)} permutations")
for positions, perm in sorted(xyz_at_jb):
    x_pos = positions[0]
    print(f"  X@{chr_idx(x_pos)}: {' '.join(chr_idx(p) for p in perm)}")
