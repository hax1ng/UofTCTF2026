#!/usr/bin/env python3
"""
Check if rotor stepping explains the D position failure.

If notch is at position C, then when R1 goes from C to D, R2 would step.
This means positions Y,Z,A,B,C have R2=R, but position D has R2=S.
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

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        fixed = tuple(i for i in range(N) if perm[i] == i)
        groups[group_key].append((r1, perm, fixed))

    # Look for the permutation at (ZXY, D, R, T) - the failing one
    # And check if there's a matching one at (ZXY, D, S, T) - R2 stepped
    
    failing_key = (('Z', 'X', 'Y'), (3, 17, 19))  # D, R, T
    stepped_key = (('Z', 'X', 'Y'), (3, 18, 19))  # D, S, T (R2 stepped to S)
    
    if failing_key in complete_perms:
        print(f"Permutation at {failing_key}:")
        perm = complete_perms[failing_key]
        print(f"  {''.join(chr_idx(p) for p in perm)}")
        fixed = [i for i in range(N) if perm[i] == i]
        print(f"  Fixed points: {[chr_idx(f) for f in fixed]}")
    else:
        print(f"No complete permutation at {failing_key}")
    
    if stepped_key in complete_perms:
        print(f"\nPermutation at {stepped_key} (R2 stepped):")
        perm = complete_perms[stepped_key]
        print(f"  {''.join(chr_idx(p) for p in perm)}")
        fixed = [i for i in range(N) if perm[i] == i]
        print(f"  Fixed points: {[chr_idx(f) for f in fixed]}")
    else:
        print(f"\nNo complete permutation at {stepped_key}")
    
    # Check if there are groups with R2=S and R3=T
    print("\n=== Looking for groups with R2=S, R3=T ===")
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if chr_idx(r2) == 'S' and chr_idx(r3) == 'T':
            print(f"Found: {order}, {len(gd)} perms at positions: {[chr_idx(r1) for r1, _, _ in gd]}")
    
    # Check the D permutation against group with R2=S, R3=T (same order ZXY)
    group_key_stepped = (('Z', 'X', 'Y'), 18, 19)  # S, T
    if group_key_stepped in groups:
        print(f"\nGroup {group_key_stepped}: {len(groups[group_key_stepped])} perms")
        print(f"Positions: {[chr_idx(r1) for r1, _, _ in groups[group_key_stepped]]}")
        
        # Check if the failing permutation matches the stepped group's Inner
        if failing_key in complete_perms:
            failing_perm = complete_perms[failing_key]
            stepped_gd = [(r1, p) for r1, p, _ in groups[group_key_stepped]]
            
            if stepped_gd:
                # Compute Inner from the first permutation in stepped group
                r1_pos0, perm0 = stepped_gd[0]
                # For now, just check cycle structure similarity
                print(f"\nComparing failing perm fixed points with stepped group:")
                for r1, perm, fixed in groups[group_key_stepped][:3]:
                    print(f"  R1={chr_idx(r1)}: fixed={[chr_idx(f) for f in fixed]}")

if __name__ == "__main__":
    main()
