#!/usr/bin/env python3
"""Check if the complete permutations are truly consistent."""

import string
import re
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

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
    return sample_pt, sample_ct, days

sample_pt, sample_ct, days = parse_log()

# For each day, track mappings
print("=== Checking for conflicts in data ===")
for day in days:
    order = tuple(day['rotor_order'])
    setting = day['setting']
    pb_pairs = day['plugboard']
    
    pb = list(range(N))
    for a, b in pb_pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    
    # Track mappings at each position state
    by_state = defaultdict(dict)
    
    for msg, ct in day['messages']:
        for pos in range(len(msg)):
            positions = ((idx(setting[0]) + 1 + pos) % N, idx(setting[1]), idx(setting[2]))
            key = (order, positions)
            pt_after_pb = pb[idx(msg[pos])]
            ct_after_pb = pb[idx(ct[pos])]
            
            if pt_after_pb in by_state[key]:
                if by_state[key][pt_after_pb] != ct_after_pb:
                    print(f"CONFLICT Day {day['day']}: {key} maps {chr_idx(pt_after_pb)} to both {chr_idx(by_state[key][pt_after_pb])} and {chr_idx(ct_after_pb)}")
            by_state[key][pt_after_pb] = ct_after_pb

print("\n=== Checking complete permutation validity ===")
# Re-build and check each permutation is a valid involution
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
incomplete = 0
for key, partial in by_state.items():
    # Complete by symmetry (if a->b, then b->a)
    to_add = {v: k for k, v in partial.items() if v not in partial}
    partial.update(to_add)
    if len(partial) == 26:
        complete[key] = [partial[i] for i in range(N)]
        # Check involution
        perm = complete[key]
        is_inv = all(perm[perm[i]] == i for i in range(N))
        fixed = sum(1 for i in range(N) if perm[i] == i)
        if not is_inv or fixed != 2:
            print(f"  {key}: involution={is_inv}, fixed={fixed}")
    else:
        incomplete += 1

print(f"Complete permutations: {len(complete)}")
print(f"Incomplete states: {incomplete}")

# Group analysis
groups = defaultdict(list)
for key, perm in complete.items():
    order, (r1, r2, r3) = key
    group_key = (order, r2, r3)
    groups[group_key].append((r1, perm))

print(f"\n=== Groups ===")
for gk, gd in sorted(groups.items()):
    order, r2, r3 = gk
    print(f"{order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")
    # Show R1 positions
    r1_positions = sorted([r1 for r1, _ in gd])
    print(f"  R1 positions: {[chr_idx(p) for p in r1_positions]}")
