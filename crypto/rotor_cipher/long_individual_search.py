#!/usr/bin/env python3
"""
Long search for individual rotors using group consistency.
This is the approach that successfully found RY with 0 errors.
"""

import string
import re
from collections import defaultdict
import random
import time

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

def score_rotor(rotor, groups, rotor_name):
    """Score based on group consistency."""
    relevant = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == rotor_name and len(gd) >= 2]
    total_errors = 0
    
    for gk, gd in relevant:
        r1_pos0, perm0 = gd[0]
        R1_perm0 = rotor_forward_perm(rotor, r1_pos0)
        R1_inv0 = compute_inverse(R1_perm0)
        Inner = compose(R1_perm0, compose(perm0, R1_inv0))
        
        for r1_pos, perm in gd[1:]:
            R1_perm = rotor_forward_perm(rotor, r1_pos)
            R1_inv = compute_inverse(R1_perm)
            Inner_p = compose(R1_perm, compose(perm, R1_inv))
            total_errors += sum(1 for a, b in zip(Inner, Inner_p) if a != b)
    
    return total_errors

def long_search(groups, rotor_name, max_time=300):
    """Long search with many restarts."""
    best_rotor = list(range(N))
    random.shuffle(best_rotor)
    best_errors = score_rotor(best_rotor, groups, rotor_name)
    
    relevant = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == rotor_name and len(gd) >= 2]
    print(f"Searching {rotor_name}: {len(relevant)} groups")
    print(f"Initial: {best_errors} errors")
    
    start = time.time()
    restarts = 0
    
    while time.time() - start < max_time:
        restarts += 1
        
        rotor = list(range(N))
        random.shuffle(rotor)
        errors = score_rotor(rotor, groups, rotor_name)
        
        # Long hill climbing
        no_improve = 0
        while no_improve < 5000:
            i, j = random.sample(range(N), 2)
            new_rotor = rotor[:]
            new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]
            new_errors = score_rotor(new_rotor, groups, rotor_name)
            
            if new_errors < errors:
                rotor, errors = new_rotor, new_errors
                no_improve = 0
            else:
                no_improve += 1
            
            if errors == 0:
                break
        
        if errors < best_errors:
            best_errors = errors
            best_rotor = rotor[:]
            print(f"Restart {restarts}: {best_errors} errors")
            if best_errors == 0:
                print(f"*** FOUND {rotor_name} ***")
                break
    
    return best_rotor, best_errors

if __name__ == "__main__":
    complete_perms = parse_log()
    
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    
    print(f"Total groups: {len(groups)}")
    
    # Search for X
    print("\n=== Searching for RX (long) ===")
    RX, errors_x = long_search(groups, 'X', max_time=120)
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Errors: {errors_x}")
    
    # Search for Z
    print("\n=== Searching for RZ (long) ===")
    RZ, errors_z = long_search(groups, 'Z', max_time=120)
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    print(f"Errors: {errors_z}")
