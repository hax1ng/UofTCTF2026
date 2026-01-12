#!/usr/bin/env python3
"""
Algebraic approach: Fix Z, derive X and Ref.

Inner = Z^(-1) @ X^(-1) @ Ref @ X @ Z
M = Z @ Inner @ Z^(-1) = X^(-1) @ Ref @ X
Ref = X @ M @ X^(-1)

For 3 Inners at positions (z1,x1), (z2,x2), (z3,x3):
- M1 = Z(z1) @ Inner1 @ Z(z1)^(-1)
- M2 = Z(z2) @ Inner2 @ Z(z2)^(-1)
- M3 = Z(z3) @ Inner3 @ Z(z3)^(-1)

All three must satisfy: Ref = X(xi) @ Mi @ X(xi)^(-1)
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

def get_constraints():
    complete_perms, sample_pt, sample_ct = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    constraints = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order == ('Y', 'Z', 'X'):
            sorted_gd = sorted(gd, key=lambda x: x[0])
            r1_pos, perm = sorted_gd[0]
            RY_perm = rotor_forward_perm(RY, r1_pos)
            RY_inv = compute_inverse(RY_perm)
            Inner = compose(RY_perm, compose(perm, RY_inv))
            constraints.append((r2, r3, Inner))  # z_pos, x_pos, Inner
    return constraints, sample_pt, sample_ct

def is_valid_involution(perm, num_fixed=0):
    """Check if perm is involution with exactly num_fixed fixed points."""
    fixed = sum(1 for i in range(N) if perm[i] == i)
    if fixed != num_fixed:
        return False
    return all(perm[perm[i]] == i for i in range(N))

def score_z_candidate(RZ, constraints):
    """
    For a given RZ, compute M for each Inner and check consistency.
    """
    Ms = []
    x_positions = []
    for z_pos, x_pos, Inner in constraints:
        Z_perm = rotor_forward_perm(RZ, z_pos)
        Z_inv = compute_inverse(Z_perm)
        M = compose(Z_perm, compose(Inner, Z_inv))
        Ms.append(M)
        x_positions.append(x_pos)
    
    return Ms, x_positions

def find_x_and_ref(RZ, constraints, max_attempts=1000):
    """
    Given RZ, try to find RX and Ref.
    
    For each Inner:
    M = Z @ Inner @ Z^(-1)
    Ref = X(x_pos) @ M @ X(x_pos)^(-1)
    
    All Ms must give the same Ref when conjugated by X at appropriate positions.
    """
    Ms, x_positions = score_z_candidate(RZ, constraints)
    
    # Strategy: try random RX and check if derived Refs are consistent
    best_RX = None
    best_Ref = None
    best_score = float('inf')
    
    for _ in range(max_attempts):
        RX = list(range(N))
        random.shuffle(RX)
        
        # Derive Ref from first M
        X_perm = rotor_forward_perm(RX, x_positions[0])
        X_inv = compute_inverse(X_perm)
        Ref = compose(X_perm, compose(Ms[0], X_inv))
        
        # Check consistency with other Ms
        score = 0
        for i in range(1, len(Ms)):
            X_perm = rotor_forward_perm(RX, x_positions[i])
            X_inv = compute_inverse(X_perm)
            expected_M = compose(X_inv, compose(Ref, X_perm))
            score += sum(1 for a, b in zip(expected_M, Ms[i]) if a != b)
        
        # Also check if Ref is valid involution with 0 fixed points
        if not is_valid_involution(Ref, 0):
            score += 100
        
        if score < best_score:
            best_score = score
            best_RX = RX[:]
            best_Ref = Ref[:]
        
        if score == 0:
            break
    
    return best_RX, best_Ref, best_score

def search(constraints, max_time=180):
    print(f"Algebraic search with {len(constraints)} constraints")
    
    best_RZ = None
    best_RX = None
    best_Ref = None
    best_score = float('inf')
    
    start = time.time()
    attempts = 0
    
    while time.time() - start < max_time:
        attempts += 1
        
        RZ = list(range(N))
        random.shuffle(RZ)
        
        RX, Ref, score = find_x_and_ref(RZ, constraints, max_attempts=500)
        
        if score < best_score:
            best_score = score
            best_RZ, best_RX, best_Ref = RZ[:], RX[:], Ref[:]
            print(f"Attempt {attempts}: score {best_score}")
        
        if best_score == 0:
            print("\n*** SOLUTION FOUND ***")
            break
    
    return best_RZ, best_RX, best_Ref, best_score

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
    constraints, sample_pt, sample_ct = get_constraints()
    
    RZ, RX, Ref, score = search(constraints, max_time=180)
    
    print(f"\nFinal: score {score}")
    if RX:
        print(f"RX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
        
        if Ref:
            fixed = [i for i in range(N) if Ref[i] == i]
            pairs = [(i, Ref[i]) for i in range(N) if Ref[i] > i]
            print(f"Ref fixed: {len(fixed)}")
            print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in sorted(pairs)]}")
            
            result = verify_sample(RX, RZ, Ref, sample_pt, sample_ct)
            matches = sum(1 for a, b in zip(result, sample_ct) if a == b)
            print(f"\nSample: {matches}/{len(sample_ct)} matches")
