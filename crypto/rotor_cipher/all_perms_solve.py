#!/usr/bin/env python3
"""
Score based on ALL 57 permutations.

For each permutation M with order (R1, R2, R3) at positions (p1, p2, p3):
M = R1(p1)^(-1) @ Inner @ R1(p1)

where Inner = R2(p2)^(-1) @ R3(p3)^(-1) @ Ref @ R3(p3) @ R2(p2)

Within a group (same order, p2, p3), Inner is constant.
So all perms in the group should satisfy: R1(p1) @ M @ R1(p1)^(-1) = Inner

Check consistency: for all pairs in a group, 
R1(p1_a) @ M_a @ R1(p1_a)^(-1) = R1(p1_b) @ M_b @ R1(p1_b)^(-1)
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

    return complete, sample_pt, sample_ct

def build_groups():
    complete_perms, sample_pt, sample_ct = parse_log()
    
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    
    return groups, complete_perms, sample_pt, sample_ct

def score_group_consistency(RX, RZ, groups):
    """
    For each group, check if all permutations give the same Inner.
    """
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    total_errors = 0
    
    for (order, r2, r3), gd in groups.items():
        if len(gd) < 2:
            continue
        
        r1_name = order[0]
        R1 = rotors[r1_name]
        
        # Compute Inner from first perm
        r1_pos0, perm0 = gd[0]
        R1_perm0 = rotor_forward_perm(R1, r1_pos0)
        R1_inv0 = compute_inverse(R1_perm0)
        Inner = compose(R1_perm0, compose(perm0, R1_inv0))
        
        # Check against all other perms
        for r1_pos, perm in gd[1:]:
            R1_perm = rotor_forward_perm(R1, r1_pos)
            R1_inv = compute_inverse(R1_perm)
            Inner_p = compose(R1_perm, compose(perm, R1_inv))
            total_errors += sum(1 for a, b in zip(Inner, Inner_p) if a != b)
    
    return total_errors

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def mutate_perm(p):
    p = p[:]
    i, j = random.sample(range(N), 2)
    p[i], p[j] = p[j], p[i]
    return p

def search(groups, max_time=180):
    best_RX = random_perm()
    best_RZ = random_perm()
    best_score = score_group_consistency(best_RX, best_RZ, groups)
    
    print(f"Initial score: {best_score}")
    
    start = time.time()
    restarts = 0
    
    while time.time() - start < max_time:
        restarts += 1
        
        RX = random_perm()
        RZ = random_perm()
        score = score_group_consistency(RX, RZ, groups)
        
        for _ in range(5000):
            new_RX = mutate_perm(RX)
            new_score = score_group_consistency(new_RX, RZ, groups)
            if new_score < score:
                RX, score = new_RX, new_score
            
            new_RZ = mutate_perm(RZ)
            new_score = score_group_consistency(RX, new_RZ, groups)
            if new_score < score:
                RZ, score = new_RZ, new_score
            
            if score == 0:
                break
        
        if score < best_score:
            best_score = score
            best_RX, best_RZ = RX[:], RZ[:]
            print(f"Restart {restarts}: score {best_score}")
            if best_score <= 26:
                print(f"  RX: {''.join(chr_idx(r) for r in RX)}")
                print(f"  RZ: {''.join(chr_idx(r) for r in RZ)}")
        
        if best_score == 0:
            print("\n*** SOLUTION FOUND ***")
            break
    
    return best_RX, best_RZ, best_score

def compute_reflector(RX, RZ, groups):
    """Once we have RX, RZ, compute Ref from a Y-first group."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    
    for (order, r2, r3), gd in groups.items():
        if order[0] != 'Y':
            continue
        
        r1_pos, perm = gd[0]
        r1_name, r2_name, r3_name = order
        
        # Compute Inner
        R1_perm = rotor_forward_perm(RY, r1_pos)
        R1_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm, R1_inv))
        
        # Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2
        # Ref = R3 @ R2 @ Inner @ R2^(-1) @ R3^(-1)
        R2 = rotors[r2_name]
        R3 = rotors[r3_name]
        R2_perm = rotor_forward_perm(R2, r2)
        R3_perm = rotor_forward_perm(R3, r3)
        R2_inv = compute_inverse(R2_perm)
        R3_inv = compute_inverse(R3_perm)
        
        Ref = compose(R3_perm, compose(R2_perm, compose(Inner, compose(R2_inv, R3_inv))))
        return Ref
    
    return None

def verify_sample(RX, RZ, Ref, sample_pt, sample_ct):
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    order = ['X', 'Y', 'Z']
    init_pos = [idx('O'), idx('J'), idx('B')]

    result = []
    for i, pt_char in enumerate(sample_pt):
        r1_pos = (init_pos[0] + 1 + i) % N
        x = pb[idx(pt_char)]
        
        for j, name in enumerate(order):
            R = rotors[name]
            pos = r1_pos if j == 0 else init_pos[j]
            R_perm = rotor_forward_perm(R, pos)
            x = R_perm[x]
        
        x = Ref[x]
        
        for j in range(len(order) - 1, -1, -1):
            name = order[j]
            R = rotors[name]
            pos = r1_pos if j == 0 else init_pos[j]
            R_perm = rotor_forward_perm(R, pos)
            R_inv = compute_inverse(R_perm)
            x = R_inv[x]
        
        x = pb[x]
        result.append(chr_idx(x))

    return ''.join(result)

if __name__ == "__main__":
    groups, complete_perms, sample_pt, sample_ct = build_groups()
    
    print(f"=== {len(groups)} groups, {len(complete_perms)} perms ===")
    for (order, r2, r3), gd in sorted(groups.items()):
        print(f"  {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")
    
    print("\n=== Searching for RX, RZ ===")
    RX, RZ, score = search(groups, max_time=180)
    
    print(f"\nFinal consistency score: {score}")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    
    if score == 0:
        Ref = compute_reflector(RX, RZ, groups)
        if Ref:
            fixed = [i for i in range(N) if Ref[i] == i]
            pairs = [(i, Ref[i]) for i in range(N) if Ref[i] > i]
            is_inv = all(Ref[Ref[i]] == i for i in range(N))
            print(f"\nRef is involution: {is_inv}")
            print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")
            print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in sorted(pairs)]}")
            
            result = verify_sample(RX, RZ, Ref, sample_pt, sample_ct)
            matches = sum(1 for a, b in zip(result, sample_ct) if a == b)
            print(f"\nSample verification: {matches}/{len(sample_ct)} matches")
            print(f"Expected: {sample_ct}")
            print(f"Got:      {result}")
