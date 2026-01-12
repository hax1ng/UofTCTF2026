#!/usr/bin/env python3
"""
Use groups where Y is first rotor to derive constraints on other rotors and reflector.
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

def parse_log(filename):
    with open(filename, 'r') as f:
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

def build_complete_perms(days, sample_pt, sample_ct):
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

sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
complete_perms = build_complete_perms(days, sample_pt, sample_ct)

groups = defaultdict(list)
for key, perm in complete_perms.items():
    order, (r1, r2, r3) = key
    group_key = (order, r2, r3)
    fixed = tuple(i for i in range(N) if perm[i] == i)
    groups[group_key].append((r1, perm, fixed))

print("=== Groups where Y is first rotor ===")
y_groups = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == 'Y']

for gk, gd in y_groups:
    order, r2, r3 = gk
    r2_name, r3_name = order[1], order[2]
    print(f"\nGroup {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")
    print(f"  R2 rotor: {r2_name}, R3 rotor: {r3_name}")
    
    # Compute Inner from first permutation using known RY
    sorted_gd = sorted(gd, key=lambda x: x[0])
    r1_pos, perm, fixed = sorted_gd[0]
    
    RY_perm = rotor_forward_perm(RY, r1_pos)
    RY_perm_inv = compute_inverse(RY_perm)
    Inner = compose(RY_perm, compose(perm, RY_perm_inv))
    
    # Check if Inner is an involution
    is_involution = all(Inner[Inner[i]] == i for i in range(N))
    inner_fixed = [i for i in range(N) if Inner[i] == i]
    
    print(f"  Inner at R1={chr_idx(r1_pos)}:")
    print(f"    Involution: {is_involution}")
    print(f"    Fixed points: {[chr_idx(f) for f in inner_fixed]}")
    
    # Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2
    # So Ref = R3 @ R2 @ Inner @ R2^(-1) @ R3^(-1)
    # But we don't know R2, R3 yet (they are X or Z)
    
    # Verify consistency: compute Inner from all positions
    print(f"  Verifying consistency across positions:")
    for r1_p, perm_p, _ in sorted_gd[1:]:
        RY_p = rotor_forward_perm(RY, r1_p)
        RY_p_inv = compute_inverse(RY_p)
        Inner_p = compose(RY_p, compose(perm_p, RY_p_inv))
        
        if Inner_p == Inner:
            print(f"    R1={chr_idx(r1_p)}: OK")
        else:
            diffs = sum(1 for a, b in zip(Inner, Inner_p) if a != b)
            print(f"    R1={chr_idx(r1_p)}: MISMATCH ({diffs} differences)")

# All Y groups should have consistent Inner, confirming RY is correct
