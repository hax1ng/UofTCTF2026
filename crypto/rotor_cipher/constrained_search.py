#!/usr/bin/env python3
"""
Use fixed point constraints to search for RX, RZ, Ref.

For Inner at (r2=Z_pos, r3=X_pos) with fixed points,
the constraint is: X(r3)[Z(r2)[i]] is a fixed point of Ref.

We enumerate over possible reflector fixed points and constrain the search.
"""

import string
import re
from collections import defaultdict
import random
import time
from itertools import combinations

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

def compute_inner_from_rotors(RZ, RX, Ref, r2, r3):
    """Compute Inner = Z(r2)^(-1) @ X(r3)^(-1) @ Ref @ X(r3) @ Z(r2)"""
    Z_perm = rotor_forward_perm(RZ, r2)
    X_perm = rotor_forward_perm(RX, r3)
    Z_inv = compute_inverse(Z_perm)
    X_inv = compute_inverse(X_perm)
    temp = compose(X_inv, compose(Ref, X_perm))
    Inner = compose(Z_inv, compose(temp, Z_perm))
    return Inner

def make_involution_with_fixed(f1, f2):
    """Create random involution with exactly f1 and f2 as fixed points."""
    remaining = [i for i in range(N) if i not in [f1, f2]]
    random.shuffle(remaining)
    ref = list(range(N))
    for i in range(0, len(remaining), 2):
        a, b = remaining[i], remaining[i+1]
        ref[a], ref[b] = b, a
    return ref

def score_solution(RZ, RX, Ref, inners):
    total = 0
    for r2, r3, target, _ in inners:
        computed = compute_inner_from_rotors(RZ, RX, Ref, r2, r3)
        total += sum(1 for a, b in zip(computed, target) if a != b)
    return total

def mutate_perm(p):
    p = p[:]
    i, j = random.sample(range(N), 2)
    p[i], p[j] = p[j], p[i]
    return p

def mutate_involution_fixed(ref, f1, f2):
    """Mutate involution while keeping f1, f2 as fixed points."""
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

def search_with_fixed_ref(inners, f1, f2, max_time=30):
    """Search for Z, X given Ref has fixed points f1, f2."""
    best_RZ = list(range(N))
    random.shuffle(best_RZ)
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_Ref = make_involution_with_fixed(f1, f2)
    best_score = score_solution(best_RZ, best_RX, best_Ref, inners)

    start = time.time()
    while time.time() - start < max_time:
        RZ = list(range(N))
        random.shuffle(RZ)
        RX = list(range(N))
        random.shuffle(RX)
        Ref = make_involution_with_fixed(f1, f2)
        score = score_solution(RZ, RX, Ref, inners)

        for _ in range(3000):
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

            new_Ref = mutate_involution_fixed(Ref, f1, f2)
            new_score = score_solution(RZ, RX, new_Ref, inners)
            if new_score < score:
                Ref, score = new_Ref, new_score
                improved = True

            if score == 0:
                break

        if score < best_score:
            best_score = score
            best_RZ, best_RX, best_Ref = RZ[:], RX[:], Ref[:]

        if best_score == 0:
            break

    return best_RZ, best_RX, best_Ref, best_score

if __name__ == "__main__":
    inners, complete_perms, sample_pt, sample_ct = parse_and_get_inners()
    print(f"Have {len(inners)} Inner permutations")
    
    # Show fixed points
    for r2, r3, _, fixed in inners:
        print(f"  Z@{chr_idx(r2)}, X@{chr_idx(r3)}: fixed={[chr_idx(f) for f in fixed]}")
    
    # Try all possible pairs of reflector fixed points
    print("\n=== Searching with different reflector fixed points ===")
    best_overall = (None, None, None, float('inf'))
    
    # Most promising pairs first (heuristic based on observed patterns)
    for f1, f2 in combinations(range(N), 2):
        RZ, RX, Ref, score = search_with_fixed_ref(inners, f1, f2, max_time=5)
        if score < best_overall[3]:
            best_overall = (RZ, RX, Ref, score)
            print(f"Ref fixed ({chr_idx(f1)}, {chr_idx(f2)}): score {score}")
            if score <= 6:
                print(f"  RZ: {''.join(chr_idx(r) for r in RZ)}")
                print(f"  RX: {''.join(chr_idx(r) for r in RX)}")
        if score == 0:
            print("\n*** FOUND SOLUTION ***")
            break
    
    RZ, RX, Ref, score = best_overall
    print(f"\nBest result: score {score}")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    fixed = [i for i in range(N) if Ref[i] == i]
    print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")
