#!/usr/bin/env python3
"""
Use conjugation structure to solve.

Inner = Z(r2)^(-1) @ X(r3)^(-1) @ Ref @ X(r3) @ Z(r2)

If we define M = X(r3)^(-1) @ Ref @ X(r3), then:
Inner = Z(r2)^(-1) @ M @ Z(r2)

But wait - M depends on r3 (X position), which varies between Inners!
Let's be more careful:

For Inner1 at (r2=L, r3=A): Inner1 = Z(L)^(-1) @ X(A)^(-1) @ Ref @ X(A) @ Z(L)
For Inner2 at (r2=D, r3=Q): Inner2 = Z(D)^(-1) @ X(Q)^(-1) @ Ref @ X(Q) @ Z(D)
For Inner3 at (r2=Y, r3=E): Inner3 = Z(Y)^(-1) @ X(E)^(-1) @ Ref @ X(E) @ Z(Y)

Strategy: Try many random Z, X combinations and check if there exists a valid Ref.
For fixed Z, X:
- Compute M1 = Z(L) @ Inner1 @ Z(L)^(-1) = X(A)^(-1) @ Ref @ X(A)
- So Ref = X(A) @ M1 @ X(A)^(-1)
- Verify against Inner2 and Inner3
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

def parse_and_get_inners():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()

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

    sample_pt = re.search(r'Sample Plaintext: ([A-Z]+)', content).group(1)
    sample_ct = re.search(r'Sample Ciphertext: ([A-Z]+)', content).group(1)
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

    by_state = defaultdict(dict)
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
            RY_perm_inv = compute_inverse(RY_perm)
            Inner = compose(RY_perm, compose(perm, RY_perm_inv))
            fixed = [i for i in range(N) if Inner[i] == i]
            inners.append((r2, r3, Inner, fixed))

    return inners, complete_perms, sample_pt, sample_ct

def check_involution(perm):
    """Check if permutation is an involution with exactly 2 fixed points."""
    fixed = sum(1 for i in range(N) if perm[i] == i)
    is_inv = all(perm[perm[i]] == i for i in range(N))
    return is_inv and fixed == 2

def score_solution(RZ, RX, inners):
    """
    For each Inner, derive what Ref should be and check consistency.
    """
    refs = []
    for r2, r3, Inner, _ in inners:
        Z_perm = rotor_forward_perm(RZ, r2)
        Z_inv = compute_inverse(Z_perm)
        X_perm = rotor_forward_perm(RX, r3)
        X_inv = compute_inverse(X_perm)
        
        # M = Z @ Inner @ Z^(-1) = X^(-1) @ Ref @ X
        # So Ref = X @ M @ X^(-1)
        M = compose(Z_perm, compose(Inner, Z_inv))
        Ref = compose(X_perm, compose(M, X_inv))
        refs.append(Ref)
    
    # All refs should be the same involution
    errors = 0
    for i in range(1, len(refs)):
        errors += sum(1 for a, b in zip(refs[0], refs[i]) if a != b)
    
    # Check if first ref is valid involution
    if check_involution(refs[0]):
        return errors, refs[0]
    else:
        return errors + 100, refs[0]

def mutate_perm(p):
    p = p[:]
    i, j = random.sample(range(N), 2)
    p[i], p[j] = p[j], p[i]
    return p

def search(inners, max_time=120):
    best_RZ = list(range(N))
    random.shuffle(best_RZ)
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_score, best_Ref = score_solution(best_RZ, best_RX, inners)
    
    print(f"Initial score: {best_score}")
    
    start = time.time()
    restarts = 0
    
    while time.time() - start < max_time:
        restarts += 1
        
        RZ = list(range(N))
        random.shuffle(RZ)
        RX = list(range(N))
        random.shuffle(RX)
        score, Ref = score_solution(RZ, RX, inners)
        
        for _ in range(5000):
            new_RZ = mutate_perm(RZ)
            new_score, new_Ref = score_solution(new_RZ, RX, inners)
            if new_score < score:
                RZ, score, Ref = new_RZ, new_score, new_Ref
            
            new_RX = mutate_perm(RX)
            new_score, new_Ref = score_solution(RZ, new_RX, inners)
            if new_score < score:
                RX, score, Ref = new_RX, new_score, new_Ref
            
            if score == 0:
                break
        
        if score < best_score:
            best_score = score
            best_RZ, best_RX, best_Ref = RZ[:], RX[:], Ref[:]
            print(f"Restart {restarts}: score {best_score}")
            if best_score < 10:
                print(f"  RZ: {''.join(chr_idx(r) for r in best_RZ)}")
                print(f"  RX: {''.join(chr_idx(r) for r in best_RX)}")
        
        if best_score == 0:
            print("\n*** SOLUTION FOUND ***")
            break
    
    return best_RZ, best_RX, best_Ref, best_score

if __name__ == "__main__":
    inners, complete_perms, sample_pt, sample_ct = parse_and_get_inners()
    print(f"Have {len(inners)} Inner permutations")
    
    for r2, r3, _, fixed in inners:
        print(f"  Z@{chr_idx(r2)}, X@{chr_idx(r3)}: fixed={[chr_idx(f) for f in fixed]}")
    
    print("\n=== Searching ===")
    RZ, RX, Ref, score = search(inners, max_time=90)
    
    print(f"\nFinal score: {score}")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    
    if score == 0:
        fixed = [i for i in range(N) if Ref[i] == i]
        pairs = [(i, Ref[i]) for i in range(N) if Ref[i] > i]
        print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")
        print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in sorted(pairs)]}")
