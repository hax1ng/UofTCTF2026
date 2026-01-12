#!/usr/bin/env python3
"""Debug Z to see which group is failing."""

import string
import re
from collections import defaultdict
import random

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

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

def analyze_group(rotor, group_data, group_key):
    """Analyze a specific group."""
    if len(group_data) < 2:
        return 0, []
    
    r1_pos0, perm0 = group_data[0]
    R1_perm = rotor_forward_perm(rotor, r1_pos0)
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))
    
    errors = []
    for r1_pos, perm in group_data[1:]:
        R1_p = rotor_forward_perm(rotor, r1_pos)
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        for i in range(N):
            if expected[i] != perm[i]:
                errors.append((r1_pos, i, expected[i], perm[i]))
    
    return len(errors), errors

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        fixed = tuple(i for i in range(N) if perm[i] == i)
        groups[group_key].append((r1, perm, fixed))

    # Best Z candidate
    RZ_str = "DJOYICGFRVBKQWENSTMZULXHAP"
    RZ = [idx(c) for c in RZ_str]
    
    print("=== Analyzing Z groups ===")
    
    z_groups = [(gk, [(r1, p) for r1, p, _ in gd])
                for gk, gd in groups.items()
                if gk[0][0] == 'Z' and len(gd) >= 2]
    
    for gk, gd in z_groups:
        order, r2, r3 = gk
        num_errors, error_list = analyze_group(RZ, gd, gk)
        print(f"\nGroup {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms, {num_errors} errors")
        if num_errors > 0:
            print(f"  Positions in group: {[chr_idx(r1) for r1, _ in gd]}")
            print(f"  Error details (r1_pos, idx, expected, actual):")
            for err in error_list[:10]:
                r1_pos, i, exp, act = err
                print(f"    R1={chr_idx(r1_pos)} pos={chr_idx(i)}: expected {chr_idx(exp)}, got {chr_idx(act)}")
    
    # Now try many random restarts focused on Z
    print("\n=== Random restart search for Z ===")
    
    best_RZ = RZ[:]
    best_errors = 26
    
    for trial in range(100):
        # Random permutation
        candidate = list(range(N))
        random.shuffle(candidate)
        
        # Hill climb
        for _ in range(500):
            i, j = random.sample(range(N), 2)
            new_candidate = candidate[:]
            new_candidate[i], new_candidate[j] = new_candidate[j], new_candidate[i]
            
            total_errors = 0
            for gk, gd in z_groups:
                num_errors, _ = analyze_group(new_candidate, gd, gk)
                total_errors += num_errors
            
            if total_errors <= sum(analyze_group(candidate, gd, gk)[0] for gk, gd in z_groups):
                candidate = new_candidate
        
        total_errors = sum(analyze_group(candidate, gd, gk)[0] for gk, gd in z_groups)
        if total_errors < best_errors:
            best_errors = total_errors
            best_RZ = candidate[:]
            print(f"Trial {trial}: {best_errors} errors")
            print(f"  {''.join(chr_idx(r) for r in best_RZ)}")
        
        if best_errors == 0:
            break
    
    print(f"\nBest Z: {best_errors} errors")
    print(f"  {''.join(chr_idx(r) for r in best_RZ)}")

if __name__ == "__main__":
    main()
