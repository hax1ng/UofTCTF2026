#!/usr/bin/env python3
"""Verify the known RY value."""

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

    return complete

# Known RY
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

complete_perms = parse_log()

groups = defaultdict(list)
for key, perm in complete_perms.items():
    order, (r1, r2, r3) = key
    group_key = (order, r2, r3)
    groups[group_key].append((r1, perm))

# Check Y-first groups
print("=== Verifying RY ===")
y_groups = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == 'Y' and len(gd) >= 2]

total_errors = 0
for gk, gd in y_groups:
    order, r2, r3 = gk
    print(f"\n{order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")
    
    # Compute Inner from first perm
    r1_pos0, perm0 = gd[0]
    R1_perm0 = rotor_forward_perm(RY, r1_pos0)
    R1_inv0 = compute_inverse(R1_perm0)
    Inner = compose(R1_perm0, compose(perm0, R1_inv0))
    
    print(f"  Inner from R1={chr_idx(r1_pos0)}")
    
    # Check against all other perms
    group_errors = 0
    for r1_pos, perm in gd[1:]:
        R1_perm = rotor_forward_perm(RY, r1_pos)
        R1_inv = compute_inverse(R1_perm)
        Inner_p = compose(R1_perm, compose(perm, R1_inv))
        errors = sum(1 for a, b in zip(Inner, Inner_p) if a != b)
        group_errors += errors
        if errors > 0:
            print(f"    R1={chr_idx(r1_pos)}: {errors} errors")
        else:
            print(f"    R1={chr_idx(r1_pos)}: OK")
    
    total_errors += group_errors
    print(f"  Group total: {group_errors} errors")

print(f"\n=== Total errors: {total_errors} ===")
