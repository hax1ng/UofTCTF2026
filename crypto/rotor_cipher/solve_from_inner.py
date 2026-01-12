#!/usr/bin/env python3
"""
Solve for Z, X, Ref using the 3 Inner permutations from Y-groups.
All 3 groups have order YZX, so:
Inner = Z(r2)^(-1) @ X(r3)^(-1) @ Ref @ X(r3) @ Z(r2)

We have 3 Inner permutations with different (r2, r3) values.
Search for Z, X, Ref that satisfy all 3 simultaneously.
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

def parse_and_get_inners():
    """Parse log and compute the 3 Inner permutations from Y-groups."""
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
    
    # Build complete permutations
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
    complete_perms = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete_perms[key] = [partial[i] for i in range(N)]
    
    # Get Y-groups
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    
    # Known RY
    RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
    RY = [idx(c) for c in RY_str]
    
    # Compute Inner for each Y-group (order YZX)
    inners = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order[0] == 'Y' and order == ('Y', 'Z', 'X'):
            sorted_gd = sorted(gd, key=lambda x: x[0])
            r1_pos, perm = sorted_gd[0]
            RY_perm = rotor_forward_perm(RY, r1_pos)
            RY_perm_inv = compute_inverse(RY_perm)
            Inner = compose(RY_perm, compose(perm, RY_perm_inv))
            inners.append((r2, r3, Inner))  # r2=Z position, r3=X position
            print(f"Inner for Z@{chr_idx(r2)}, X@{chr_idx(r3)}: fixed={[chr_idx(i) for i in range(N) if Inner[i]==i]}")
    
    return inners, sample_pt, sample_ct

def compute_inner_from_rotors(RZ, RX, Ref, r2, r3):
    """Compute Inner = Z(r2)^(-1) @ X(r3)^(-1) @ Ref @ X(r3) @ Z(r2)"""
    Z_perm = rotor_forward_perm(RZ, r2)
    X_perm = rotor_forward_perm(RX, r3)
    Z_perm_inv = compute_inverse(Z_perm)
    X_perm_inv = compute_inverse(X_perm)
    
    # Ref' = X^(-1) @ Ref @ X
    # Inner = Z^(-1) @ Ref' @ Z
    temp = compose(X_perm_inv, compose(Ref, X_perm))
    Inner = compose(Z_perm_inv, compose(temp, Z_perm))
    return Inner

def score_solution(RZ, RX, Ref, inners):
    """Count total mismatches across all Inner permutations."""
    total_errors = 0
    for r2, r3, target_inner in inners:
        computed = compute_inner_from_rotors(RZ, RX, Ref, r2, r3)
        errors = sum(1 for a, b in zip(computed, target_inner) if a != b)
        total_errors += errors
    return total_errors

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

def search(inners, max_time=60):
    """Search for Z, X, Ref that match all Inner permutations."""
    best_RZ = random_perm()
    best_RX = random_perm()
    best_Ref = random_involution()
    best_score = score_solution(best_RZ, best_RX, best_Ref, inners)
    
    print(f"Initial score: {best_score}")
    
    start_time = time.time()
    iteration = 0
    
    while time.time() - start_time < max_time:
        iteration += 1
        
        # Random restart
        RZ = random_perm()
        RX = random_perm()
        Ref = random_involution()
        score = score_solution(RZ, RX, Ref, inners)
        
        # Hill climb
        for _ in range(3000):
            # Try all mutations, keep best
            improved = False
            
            new_RZ = mutate_perm(RZ)
            new_score = score_solution(new_RZ, RX, Ref, inners)
            if new_score < score:
                RZ, score = new_RZ, new_score
                improved = True
            
            new_RX = mutate_perm(RX)
            new_score = score_solution(RZ, new_RX, Ref, inners)
            if new_score < score:
                RX, score = new_RX, new_score
                improved = True
            
            new_Ref = mutate_involution(Ref)
            new_score = score_solution(RZ, RX, new_Ref, inners)
            if new_score < score:
                Ref, score = new_Ref, new_score
                improved = True
            
            if score == 0:
                break
        
        if score < best_score:
            best_score = score
            best_RZ, best_RX, best_Ref = RZ[:], RX[:], Ref[:]
            print(f"Iteration {iteration}: score {best_score}")
            print(f"  RZ: {''.join(chr_idx(r) for r in best_RZ)}")
            print(f"  RX: {''.join(chr_idx(r) for r in best_RX)}")
        
        if best_score == 0:
            print("\n*** SOLUTION FOUND ***")
            break
    
    return best_RZ, best_RX, best_Ref, best_score

if __name__ == "__main__":
    inners, sample_pt, sample_ct = parse_and_get_inners()
    print(f"\nSearching with {len(inners)} Inner constraints...")
    
    RZ, RX, Ref, score = search(inners, max_time=45)
    
    print(f"\nFinal score: {score}")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    
    pairs = [(i, Ref[i]) for i in range(N) if Ref[i] > i]
    fixed = [i for i in range(N) if Ref[i] == i]
    print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")
    print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in sorted(pairs)]}")
