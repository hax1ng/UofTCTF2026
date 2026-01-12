#!/usr/bin/env python3
"""Analyze X groups to understand why search is harder."""

import string
import re
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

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

    print("=== X groups ===")
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order[0] == 'X':
            print(f"\n{order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")
            sorted_gd = sorted(gd, key=lambda x: x[0])
            for r1, perm, fixed in sorted_gd:
                print(f"  R1={chr_idx(r1)}: fixed={[chr_idx(f) for f in fixed]}")

    # Check sample specifically - order XYZ, R2=J, R3=B
    print("\n=== Sample group (XYZ, J, B) ===")
    sample_gk = (('X', 'Y', 'Z'), idx('J'), idx('B'))
    if sample_gk in groups:
        gd = groups[sample_gk]
        print(f"Positions: {[chr_idx(r1) for r1, _, _ in sorted(gd, key=lambda x: x[0])]}")
        print(f"Expected positions from sample (len 35, start O): P through X (wrap around)")
        
        # Sample starts at O, steps to P, Q, R, ... for 35 chars
        expected = [(idx('O') + 1 + i) % N for i in range(35)]
        print(f"Expected: {[chr_idx(p) for p in expected]}")
        
        actual = sorted([r1 for r1, _, _ in gd])
        print(f"Actual: {[chr_idx(p) for p in actual]}")
        
        # Check coverage
        actual_set = set(actual)
        expected_set = set(expected)
        print(f"\nExpected coverage: {len(expected_set)}")
        print(f"Actual coverage: {len(actual_set)}")
        print(f"Missing: {[chr_idx(p) for p in expected_set - actual_set]}")
        print(f"Extra: {[chr_idx(p) for p in actual_set - expected_set]}")
    else:
        print("Group not found!")

if __name__ == "__main__":
    main()
