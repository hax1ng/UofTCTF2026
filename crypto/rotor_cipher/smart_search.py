#!/usr/bin/env python3
"""
Use known RY to guide search for RX and RZ.

Key insight: For Y-first groups, we can compute the exact Inner permutation.
Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2

For YZX groups: Inner = Z^(-1) @ X^(-1) @ Ref @ X @ Z
This constrains Z, X, and Ref together.

Strategy:
1. Compute Inner for each Y-group
2. Search for Z, X, Ref that satisfy all Inners simultaneously
3. Use simulated annealing with temperature schedule
"""

import string
import re
from collections import defaultdict
import random
import time
import math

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

def get_y_group_inners():
    """Get Inner permutations from Y-first groups."""
    complete_perms, sample_pt, sample_ct = parse_log()
    
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    
    inners = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order == ('Y', 'Z', 'X'):
            sorted_gd = sorted(gd, key=lambda x: x[0])
            r1_pos, perm = sorted_gd[0]
            RY_perm = rotor_forward_perm(RY, r1_pos)
            RY_inv = compute_inverse(RY_perm)
            Inner = compose(RY_perm, compose(perm, RY_inv))
            inners.append((r2, r3, Inner))  # r2=Z pos, r3=X pos
    
    return inners, complete_perms, sample_pt, sample_ct

def compute_inner_from_rotors(RZ, RX, Ref, z_pos, x_pos):
    """Inner = Z^(-1) @ X^(-1) @ Ref @ X @ Z"""
    Z_perm = rotor_forward_perm(RZ, z_pos)
    X_perm = rotor_forward_perm(RX, x_pos)
    Z_inv = compute_inverse(Z_perm)
    X_inv = compute_inverse(X_perm)
    temp = compose(X_inv, compose(Ref, X_perm))
    return compose(Z_inv, compose(temp, Z_perm))

def score_solution(RZ, RX, Ref, inners):
    total = 0
    for z_pos, x_pos, target in inners:
        computed = compute_inner_from_rotors(RZ, RX, Ref, z_pos, x_pos)
        total += sum(1 for a, b in zip(computed, target) if a != b)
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

def mutate_perm(p, k=1):
    p = p[:]
    for _ in range(k):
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

def simulated_annealing(inners, max_time=300):
    """Simulated annealing search."""
    best_RZ = random_perm()
    best_RX = random_perm()
    best_Ref = random_involution()
    best_score = score_solution(best_RZ, best_RX, best_Ref, inners)
    
    RZ, RX, Ref = best_RZ[:], best_RX[:], best_Ref[:]
    score = best_score
    
    print(f"Initial score: {score}")
    
    T = 50.0  # Initial temperature
    T_min = 0.1
    alpha = 0.9995
    
    start = time.time()
    iteration = 0
    
    while time.time() - start < max_time and T > T_min:
        iteration += 1
        
        # Choose mutation
        choice = random.randint(0, 2)
        if choice == 0:
            new_RZ = mutate_perm(RZ)
            new_score = score_solution(new_RZ, RX, Ref, inners)
            if new_score < score or random.random() < math.exp((score - new_score) / T):
                RZ, score = new_RZ, new_score
        elif choice == 1:
            new_RX = mutate_perm(RX)
            new_score = score_solution(RZ, new_RX, Ref, inners)
            if new_score < score or random.random() < math.exp((score - new_score) / T):
                RX, score = new_RX, new_score
        else:
            new_Ref = mutate_involution(Ref)
            new_score = score_solution(RZ, RX, new_Ref, inners)
            if new_score < score or random.random() < math.exp((score - new_score) / T):
                Ref, score = new_Ref, new_score
        
        if score < best_score:
            best_score = score
            best_RZ, best_RX, best_Ref = RZ[:], RX[:], Ref[:]
            print(f"Iter {iteration}, T={T:.2f}: score {best_score}")
            if best_score == 0:
                break
        
        T *= alpha
        
        # Periodic reheat
        if iteration % 100000 == 0:
            T = max(T, 10.0)
    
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
    inners, complete_perms, sample_pt, sample_ct = get_y_group_inners()
    
    print(f"=== {len(inners)} Inner constraints from Y-groups ===")
    for z_pos, x_pos, inner in inners:
        fixed = [chr_idx(i) for i in range(N) if inner[i] == i]
        print(f"  Z@{chr_idx(z_pos)}, X@{chr_idx(x_pos)}: fixed={fixed}")
    
    print("\n=== Simulated Annealing Search ===")
    RZ, RX, Ref, score = simulated_annealing(inners, max_time=180)
    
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
