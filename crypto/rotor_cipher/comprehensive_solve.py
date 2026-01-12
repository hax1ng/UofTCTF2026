#!/usr/bin/env python3
"""
Comprehensive solver using ALL groups where RY is known.

YZX: Inner = Z^(-1) @ X^(-1) @ Ref @ X @ Z (3 groups)
ZYX: Inner = Y^(-1) @ X^(-1) @ Ref @ X @ Y (we know Y!) (2 groups)
XYZ: Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y (we know Y!) (1 group)
XZY: Inner = Z^(-1) @ Y^(-1) @ Ref @ Y @ Z (we know Y!) (2 groups)
ZXY: Inner = X^(-1) @ Y^(-1) @ Ref @ Y @ X (we know Y!) (2 groups)

For groups where we know the Inner (using RY), we can derive constraints.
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

def build_constraints():
    """Build Inner constraints from all groups."""
    complete_perms, sample_pt, sample_ct = parse_log()
    
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    
    constraints = []
    
    for (order, r2, r3), gd in groups.items():
        sorted_gd = sorted(gd, key=lambda x: x[0])
        r1_pos, perm = sorted_gd[0]
        r1_name, r2_name, r3_name = order
        
        if r1_name == 'Y':
            # YZX or YXZ - we know R1
            R1_perm = rotor_forward_perm(RY, r1_pos)
            R1_inv = compute_inverse(R1_perm)
            Inner = compose(R1_perm, compose(perm, R1_inv))
            constraints.append({
                'order': order,
                'positions': (r1_pos, r2, r3),
                'inner': Inner,
                'r2_name': r2_name,
                'r3_name': r3_name,
                'r2_pos': r2,
                'r3_pos': r3,
                'type': 'Y_first'
            })
    
    return constraints, complete_perms, sample_pt, sample_ct

def compute_inner(RX, RZ, Ref, r2_name, r3_name, r2_pos, r3_pos):
    """Compute Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2"""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    R2 = rotors[r2_name]
    R3 = rotors[r3_name]
    R2_perm = rotor_forward_perm(R2, r2_pos)
    R3_perm = rotor_forward_perm(R3, r3_pos)
    R2_inv = compute_inverse(R2_perm)
    R3_inv = compute_inverse(R3_perm)
    temp = compose(R3_inv, compose(Ref, R3_perm))
    Inner = compose(R2_inv, compose(temp, R2_perm))
    return Inner

def score_solution(RX, RZ, Ref, constraints):
    total = 0
    for c in constraints:
        computed = compute_inner(RX, RZ, Ref, c['r2_name'], c['r3_name'], c['r2_pos'], c['r3_pos'])
        total += sum(1 for a, b in zip(computed, c['inner']) if a != b)
    return total

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def random_involution():
    fixed = random.sample(range(N), 2)
    remaining = [i for i in range(N) if i not in fixed]
    random.shuffle(remaining)
    ref = list(range(N))
    for i in range(0, len(remaining), 2):
        a, b = remaining[i], remaining[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    p = p[:]
    i, j = random.sample(range(N), 2)
    p[i], p[j] = p[j], p[i]
    return p

def mutate_involution(ref):
    ref = ref[:]
    pairs = [(i, ref[i]) for i in range(N) if ref[i] > i]
    if len(pairs) >= 2:
        (a, b), (c, d) = random.sample(pairs, 2)
        if random.random() < 0.5:
            ref[a], ref[c] = c, a
            ref[b], ref[d] = d, b
        else:
            ref[a], ref[d] = d, a
            ref[b], ref[c] = c, b
    return ref

def search(constraints, max_time=120):
    best_RX = random_perm()
    best_RZ = random_perm()
    best_Ref = random_involution()
    best_score = score_solution(best_RX, best_RZ, best_Ref, constraints)
    
    print(f"Using {len(constraints)} constraints")
    print(f"Initial score: {best_score}")
    
    start = time.time()
    restarts = 0
    
    while time.time() - start < max_time:
        restarts += 1
        
        RX = random_perm()
        RZ = random_perm()
        Ref = random_involution()
        score = score_solution(RX, RZ, Ref, constraints)
        
        for _ in range(5000):
            improved = False
            
            new_RX = mutate_perm(RX)
            new_score = score_solution(new_RX, RZ, Ref, constraints)
            if new_score < score:
                RX, score = new_RX, new_score
                improved = True
            
            new_RZ = mutate_perm(RZ)
            new_score = score_solution(RX, new_RZ, Ref, constraints)
            if new_score < score:
                RZ, score = new_RZ, new_score
                improved = True
            
            new_Ref = mutate_involution(Ref)
            new_score = score_solution(RX, RZ, new_Ref, constraints)
            if new_score < score:
                Ref, score = new_Ref, new_score
                improved = True
            
            if score == 0:
                break
        
        if score < best_score:
            best_score = score
            best_RX, best_RZ, best_Ref = RX[:], RZ[:], Ref[:]
            print(f"Restart {restarts}: score {best_score}")
        
        if best_score == 0:
            print("\n*** SOLUTION FOUND ***")
            break
    
    return best_RX, best_RZ, best_Ref, best_score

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
    constraints, complete_perms, sample_pt, sample_ct = build_constraints()
    
    print("=== Constraints from Y-first groups ===")
    for c in constraints:
        print(f"  {c['order']} R2={chr_idx(c['r2_pos'])} R3={chr_idx(c['r3_pos'])}")
    
    print("\n=== Searching ===")
    RX, RZ, Ref, score = search(constraints, max_time=120)
    
    print(f"\nFinal score: {score}")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    
    fixed = [i for i in range(N) if Ref[i] == i]
    pairs = [(i, Ref[i]) for i in range(N) if Ref[i] > i]
    print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")
    print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in sorted(pairs)]}")
    
    result = verify_sample(RX, RZ, Ref, sample_pt, sample_ct)
    matches = sum(1 for a, b in zip(result, sample_ct) if a == b)
    print(f"\nSample verification: {matches}/{len(sample_ct)} matches")
    print(f"Expected: {sample_ct}")
    print(f"Got:      {result}")
