#!/usr/bin/env python3
"""
Use ALL 57 complete permutations with known RY to solve for RX, RZ, Ref.

For each permutation with order (R1, R2, R3) at positions (p1, p2, p3):
M = R1(p1)^(-1) @ R2(p2)^(-1) @ R3(p3)^(-1) @ Ref @ R3(p3) @ R2(p2) @ R1(p1)

Since we know RY, any permutation involving Y gives constraints on RX, RZ, Ref.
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

def parse_and_build():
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

    return complete_perms, sample_pt, sample_ct

# Known RY
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

def compute_expected_perm(RX, RZ, Ref, order, positions):
    """Compute the permutation for given rotors and settings."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    p1, p2, p3 = positions
    r1_name, r2_name, r3_name = order

    R1_perm = rotor_forward_perm(rotors[r1_name], p1)
    R2_perm = rotor_forward_perm(rotors[r2_name], p2)
    R3_perm = rotor_forward_perm(rotors[r3_name], p3)
    R1_inv = compute_inverse(R1_perm)
    R2_inv = compute_inverse(R2_perm)
    R3_inv = compute_inverse(R3_perm)

    # M = R1^(-1) @ R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2 @ R1
    temp = compose(R3_inv, compose(Ref, R3_perm))
    temp = compose(R2_inv, compose(temp, R2_perm))
    result = compose(R1_inv, compose(temp, R1_perm))
    return result

def score_full(RX, RZ, Ref, complete_perms):
    """Score based on all 57 complete permutations."""
    total_errors = 0
    for key, perm in complete_perms.items():
        order, positions = key
        expected = compute_expected_perm(RX, RZ, Ref, order, positions)
        errors = sum(1 for a, b in zip(expected, perm) if a != b)
        total_errors += errors
    return total_errors

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def random_involution():
    # 2 fixed points, 12 pairs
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

def search(complete_perms, max_time=180):
    best_RX = random_perm()
    best_RZ = random_perm()
    best_Ref = random_involution()
    best_score = score_full(best_RX, best_RZ, best_Ref, complete_perms)

    print(f"Initial score: {best_score} (across {len(complete_perms)} perms)")

    start_time = time.time()
    iteration = 0
    restarts = 0

    while time.time() - start_time < max_time:
        restarts += 1

        # Random restart
        RX = random_perm()
        RZ = random_perm()
        Ref = random_involution()
        score = score_full(RX, RZ, Ref, complete_perms)

        # Hill climb
        improvements = 0
        for _ in range(5000):
            iteration += 1
            improved = False

            # Try mutating each component
            new_RX = mutate_perm(RX)
            new_score = score_full(new_RX, RZ, Ref, complete_perms)
            if new_score < score:
                RX, score = new_RX, new_score
                improved = True

            new_RZ = mutate_perm(RZ)
            new_score = score_full(RX, new_RZ, Ref, complete_perms)
            if new_score < score:
                RZ, score = new_RZ, new_score
                improved = True

            new_Ref = mutate_involution(Ref)
            new_score = score_full(RX, RZ, new_Ref, complete_perms)
            if new_score < score:
                Ref, score = new_Ref, new_score
                improved = True

            if improved:
                improvements += 1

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
    """Verify by simulating encryption."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    order = ['X', 'Y', 'Z']
    init_pos = [idx('O'), idx('J'), idx('B')]

    result = []
    for i, pt_char in enumerate(sample_pt):
        # Step rotor 1
        r1_pos = (init_pos[0] + 1 + i) % N

        # Plugboard in
        x = pb[idx(pt_char)]

        # Forward through rotors
        for j, name in enumerate(order):
            R = rotors[name]
            pos = r1_pos if j == 0 else init_pos[j]
            R_perm = rotor_forward_perm(R, pos)
            x = R_perm[x]

        # Reflector
        x = Ref[x]

        # Backward through rotors
        for j in range(len(order) - 1, -1, -1):
            name = order[j]
            R = rotors[name]
            pos = r1_pos if j == 0 else init_pos[j]
            R_perm = rotor_forward_perm(R, pos)
            R_inv = compute_inverse(R_perm)
            x = R_inv[x]

        # Plugboard out
        x = pb[x]
        result.append(chr_idx(x))

    return ''.join(result)

if __name__ == "__main__":
    complete_perms, sample_pt, sample_ct = parse_and_build()
    print(f"Built {len(complete_perms)} complete permutations")
    print(f"Sample: {sample_pt[:20]}... -> {sample_ct[:20]}...")

    RX, RZ, Ref, score = search(complete_perms, max_time=120)

    print(f"\nFinal score: {score}")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

    pairs = [(i, Ref[i]) for i in range(N) if Ref[i] > i]
    fixed = [i for i in range(N) if Ref[i] == i]
    print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")
    print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in sorted(pairs)]}")

    # Verify sample
    result = verify_sample(RX, RZ, Ref, sample_pt, sample_ct)
    matches = sum(1 for a, b in zip(result, sample_ct) if a == b)
    print(f"\nSample verification: {matches}/{len(sample_ct)} matches")
    print(f"Expected: {sample_ct}")
    print(f"Got:      {result}")
