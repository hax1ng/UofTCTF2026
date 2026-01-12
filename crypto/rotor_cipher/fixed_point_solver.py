#!/usr/bin/env python3
"""
Use fixed point constraints to solve.

If i is fixed in Inner at (z_pos, x_pos), then X(x_pos)[Z(z_pos)[i]] is fixed in Ref.

Ref has exactly 2 fixed points. So all fixed point images must map to just 2 values.
"""

import string
import re
from collections import defaultdict
import random
import time
from itertools import combinations, product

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

    return complete

def get_fixed_point_constraints():
    """Get fixed point constraints from Y-first groups."""
    complete_perms = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    
    constraints = []  # (z_pos, x_pos, inner_fixed_points)
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order == ('Y', 'Z', 'X'):
            sorted_gd = sorted(gd, key=lambda x: x[0])
            r1_pos, perm = sorted_gd[0]
            RY_perm = rotor_forward_perm(RY, r1_pos)
            RY_inv = compute_inverse(RY_perm)
            Inner = compose(RY_perm, compose(perm, RY_inv))
            fixed = [i for i in range(N) if Inner[i] == i]
            constraints.append((r2, r3, fixed, Inner))
    
    return constraints

def get_transform_image(RZ, RX, z_pos, x_pos, letter):
    """Compute X(x_pos)[Z(z_pos)[letter]]"""
    Z_perm = rotor_forward_perm(RZ, z_pos)
    X_perm = rotor_forward_perm(RX, x_pos)
    return X_perm[Z_perm[letter]]

def check_fixed_point_consistency(RZ, RX, constraints, ref_fixed):
    """Check if all Inner fixed points map to ref_fixed."""
    f1, f2 = ref_fixed
    for z_pos, x_pos, inner_fixed, _ in constraints:
        for i in inner_fixed:
            img = get_transform_image(RZ, RX, z_pos, x_pos, i)
            if img not in [f1, f2]:
                return False
    return True

def compute_inner_from_rotors(RZ, RX, Ref, z_pos, x_pos):
    Z_perm = rotor_forward_perm(RZ, z_pos)
    X_perm = rotor_forward_perm(RX, x_pos)
    Z_inv = compute_inverse(Z_perm)
    X_inv = compute_inverse(X_perm)
    temp = compose(X_inv, compose(Ref, X_perm))
    return compose(Z_inv, compose(temp, Z_perm))

def score_solution(RZ, RX, Ref, constraints):
    total = 0
    for z_pos, x_pos, _, target in constraints:
        computed = compute_inner_from_rotors(RZ, RX, Ref, z_pos, x_pos)
        total += sum(1 for a, b in zip(computed, target) if a != b)
    return total

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def make_involution_with_fixed(f1, f2):
    remaining = [i for i in range(N) if i not in [f1, f2]]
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

def mutate_involution_fixed(ref, f1, f2):
    ref = ref[:]
    pairs = [(i, ref[i]) for i in range(N) if ref[i] > i and i not in [f1, f2]]
    if len(pairs) >= 2:
        (a, b), (c, d) = random.sample(pairs, 2)
        if random.random() < 0.5:
            ref[a], ref[c] = c, a
            ref[b], ref[d] = d, b
        else:
            ref[a], ref[d] = d, a
            ref[b], ref[c] = c, b
    return ref

def search_with_fixed(constraints, f1, f2, max_time=10):
    best_RZ = random_perm()
    best_RX = random_perm()
    best_Ref = make_involution_with_fixed(f1, f2)
    best_score = score_solution(best_RZ, best_RX, best_Ref, constraints)
    
    start = time.time()
    while time.time() - start < max_time:
        RZ = random_perm()
        RX = random_perm()
        Ref = make_involution_with_fixed(f1, f2)
        score = score_solution(RZ, RX, Ref, constraints)
        
        for _ in range(5000):
            new_RZ = mutate_perm(RZ)
            new_score = score_solution(new_RZ, RX, Ref, constraints)
            if new_score < score:
                RZ, score = new_RZ, new_score
            
            new_RX = mutate_perm(RX)
            new_score = score_solution(RZ, new_RX, Ref, constraints)
            if new_score < score:
                RX, score = new_RX, new_score
            
            new_Ref = mutate_involution_fixed(Ref, f1, f2)
            new_score = score_solution(RZ, RX, new_Ref, constraints)
            if new_score < score:
                Ref, score = new_Ref, new_score
            
            if score == 0:
                break
        
        if score < best_score:
            best_score = score
            best_RZ, best_RX, best_Ref = RZ[:], RX[:], Ref[:]
        
        if best_score == 0:
            break
    
    return best_RZ, best_RX, best_Ref, best_score

if __name__ == "__main__":
    constraints = get_fixed_point_constraints()
    
    print("=== Fixed point constraints ===")
    all_fixed = []
    for z_pos, x_pos, fixed, _ in constraints:
        print(f"Z@{chr_idx(z_pos)}, X@{chr_idx(x_pos)}: fixed={[chr_idx(f) for f in fixed]}")
        all_fixed.extend(fixed)
    
    # Fixed points that appear: S, U, W, Z, O
    unique_fixed = list(set(all_fixed))
    print(f"\nUnique fixed points in Inners: {[chr_idx(f) for f in unique_fixed]}")
    
    print("\n=== Trying all possible reflector fixed point pairs ===")
    best_overall = (None, None, None, float('inf'), None)
    
    for f1, f2 in combinations(range(N), 2):
        RZ, RX, Ref, score = search_with_fixed(constraints, f1, f2, max_time=3)
        if score < best_overall[3]:
            best_overall = (RZ, RX, Ref, score, (f1, f2))
            print(f"Ref fixed=({chr_idx(f1)}, {chr_idx(f2)}): score {score}")
        if score == 0:
            print("\n*** FOUND SOLUTION ***")
            break
    
    RZ, RX, Ref, score, ref_fixed = best_overall
    print(f"\nBest: score {score}, Ref fixed={[chr_idx(f) for f in ref_fixed]}")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
