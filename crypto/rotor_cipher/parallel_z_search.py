#!/usr/bin/env python3
"""
Massive parallel search for Z.
"""

import string
import re
from collections import defaultdict
import random
import multiprocessing as mp
from functools import partial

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

def score_z(rotor, z_groups_data):
    total_errors = 0
    for gd in z_groups_data:
        if len(gd) < 2:
            continue
        r1_pos0, perm0 = gd[0]
        R1_perm = rotor_forward_perm(rotor, r1_pos0)
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))
        for r1_pos, perm in gd[1:]:
            R1_p = rotor_forward_perm(rotor, r1_pos)
            R1_p_inv = compute_inverse(R1_p)
            expected = compose(R1_p_inv, compose(Inner, R1_p))
            total_errors += sum(1 for i in range(N) if expected[i] != perm[i])
    return total_errors

def hill_climb(z_groups_data, max_iters=5000):
    """Single hill climb run."""
    random.seed()
    
    rotor = list(range(N))
    random.shuffle(rotor)
    best_errors = score_z(rotor, z_groups_data)
    
    for _ in range(max_iters):
        i, j = random.sample(range(N), 2)
        rotor[i], rotor[j] = rotor[j], rotor[i]
        errors = score_z(rotor, z_groups_data)
        if errors <= best_errors:
            best_errors = errors
            if errors == 0:
                return rotor, errors
        else:
            rotor[i], rotor[j] = rotor[j], rotor[i]
    
    return rotor, best_errors

def worker(args):
    """Worker function for parallel search."""
    z_groups_data, trial = args
    return hill_climb(z_groups_data, max_iters=10000)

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

    z_groups_data = [[(r1, p) for r1, p, _ in gd]
                     for gk, gd in groups.items()
                     if gk[0][0] == 'Z' and len(gd) >= 2]

    print(f"Z has {len(z_groups_data)} groups")
    print("Running parallel search (100 trials)...")
    
    # Run many parallel searches
    n_trials = 100
    
    best_rotor = None
    best_errors = float('inf')
    
    for i in range(n_trials):
        rotor, errors = hill_climb(z_groups_data, max_iters=10000)
        if errors < best_errors:
            best_errors = errors
            best_rotor = rotor[:]
            print(f"Trial {i}: {errors} errors")
            if errors == 0:
                break
    
    print(f"\nBest Z: {best_errors} errors")
    print(f"RZ: {''.join(chr_idx(r) for r in best_rotor)}")
    
    # Per-group breakdown
    print("\nPer-group errors:")
    for gd in z_groups_data:
        r1_pos0, perm0 = gd[0]
        R1_perm = rotor_forward_perm(best_rotor, r1_pos0)
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))
        errors = 0
        for r1_pos, perm in gd[1:]:
            R1_p = rotor_forward_perm(best_rotor, r1_pos)
            R1_p_inv = compute_inverse(R1_p)
            expected = compose(R1_p_inv, compose(Inner, R1_p))
            errors += sum(1 for i in range(N) if expected[i] != perm[i])
        print(f"  Group starting at R1={chr_idx(r1_pos0)}: {errors} errors")

if __name__ == "__main__":
    main()
