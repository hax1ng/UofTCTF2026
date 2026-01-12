#!/usr/bin/env python3
"""Investigate why one Z group fails consistently."""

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

# Known RY
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()

    sample_pt = re.search(r'Sample Plaintext: ([A-Z]+)', content).group(1)
    sample_ct = re.search(r'Sample Ciphertext: ([A-Z]+)', content).group(1)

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

complete_perms, days = parse_log()

# Group by order and (r2, r3)
groups = defaultdict(list)
for key, perm in complete_perms.items():
    order, (r1, r2, r3) = key
    group_key = (order, r2, r3)
    groups[group_key].append((r1, perm))

# Look at all Z-first groups
print("=== Z-first groups ===")
z_groups = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == 'Z']

for gk, gd in z_groups:
    order, r2, r3 = gk
    print(f"\n{order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")
    
    # Check pairwise consistency
    sorted_gd = sorted(gd, key=lambda x: x[0])
    r1_positions = [r1 for r1, _ in sorted_gd]
    print(f"  R1 positions: {[chr_idx(p) for p in r1_positions]}")
    
    # Check if all pairs give consistent Inner
    # For arbitrary RZ, each perm should give same Inner = RZ(r1) @ M @ RZ(r1)^(-1)
    # But since we don't know RZ, check if cycle structures match
    for r1, perm in sorted_gd:
        fixed = [i for i in range(N) if perm[i] == i]
        cycles = []
        visited = [False] * N
        for i in range(N):
            if not visited[i]:
                cycle = []
                j = i
                while not visited[j]:
                    visited[j] = True
                    cycle.append(j)
                    j = perm[j]
                cycles.append(len(cycle))
        cycles.sort()
        print(f"  R1={chr_idx(r1)}: fixed={[chr_idx(f) for f in fixed]}, cycles={cycles}")

print("\n=== Looking at day settings for Z-first groups ===")
for day in days:
    order = tuple(day['rotor_order'])
    if order[0] == 'Z':
        print(f"Day {day['day']}: {order}, setting={day['setting']}")
