#!/usr/bin/env python3
"""
Hill climbing solver using ALL data points.

With 6000+ data points, we can directly score candidate solutions
and use hill climbing to find the correct one.
"""

import string
import re
from collections import defaultdict
import random
from typing import List, Dict

ALPHA = string.ascii_uppercase
N = 26

def idx(c: str) -> int:
    return ord(c) - ord('A')

def chr_idx(i: int) -> str:
    return chr(ord('A') + i)

def parse_log(filename: str):
    days = []
    current_day = None
    sample_pt = None
    sample_ct = None

    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if line.startswith('Sample Plaintext:'):
                sample_pt = line.split(': ')[1]
            elif line.startswith('Sample Ciphertext:'):
                sample_ct = line.split(': ')[1]
            elif not line or line.startswith('Sample') or line.startswith('Begin'):
                continue
            elif line[0].isdigit() and 'rotor:' in line:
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
            elif current_day is not None and 'msg:' in line:
                match = re.match(r"\s*(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
                if match:
                    current_day['messages'].append((match.group(2), match.group(3)))

    return days, sample_pt, sample_ct

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm):
        inv[p] = i
    return inv

def build_constraints(days, sample_pt, sample_ct):
    """Build all encryption constraints as (pt_inner, ct_inner, order, positions) tuples."""
    constraints = []

    # Sample
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start, y_pos, z_pos = idx('O'), idx('J'), idx('B')

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        constraints.append((pb[idx(sample_pt[i])], pb[idx(sample_ct[i])], ('X', 'Y', 'Z'), (x_pos, y_pos, z_pos)))

    # Days
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                constraints.append((
                    pb[idx(msg[pos])],
                    pb[idx(ct[pos])],
                    order,
                    (r1_pos, idx(setting[1]), idx(setting[2]))
                ))

    return constraints

def encrypt_char(x, RX, RY, RZ, RX_inv, RY_inv, RZ_inv, Ref, order, positions):
    """Encrypt one character."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {'X': RX_inv, 'Y': RY_inv, 'Z': RZ_inv}

    y = x
    # Forward
    for i, name in enumerate(order):
        p = positions[i]
        entry = (y + p) % N
        y = (rotors[name][entry] - p) % N

    # Reflector
    y = Ref[y]

    # Backward
    for i in range(2, -1, -1):
        name = order[i]
        p = positions[i]
        entry = (y + p) % N
        y = (rotor_invs[name][entry] - p) % N

    return y

def count_correct(RX, RY, RZ, Ref, constraints, sample_size=None):
    """Count correct encryptions."""
    RX_inv = compute_inverse(RX)
    RY_inv = compute_inverse(RY)
    RZ_inv = compute_inverse(RZ)

    if sample_size and sample_size < len(constraints):
        test_constraints = random.sample(constraints, sample_size)
    else:
        test_constraints = constraints

    correct = 0
    for pt, ct, order, pos in test_constraints:
        result = encrypt_char(pt, RX, RY, RZ, RX_inv, RY_inv, RZ_inv, Ref, order, pos)
        if result == ct:
            correct += 1

    return correct

def generate_random_reflector():
    """Generate a random reflector with exactly 2 fixed points."""
    fixed = random.sample(range(N), 2)
    remaining = [i for i in range(N) if i not in fixed]
    random.shuffle(remaining)

    ref = list(range(N))
    for i in range(0, len(remaining), 2):
        a, b = remaining[i], remaining[i+1]
        ref[a] = b
        ref[b] = a

    return ref

def mutate_rotor(rotor):
    """Mutate a rotor by swapping two positions."""
    new = rotor[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_reflector(ref):
    """Mutate reflector while keeping 2 fixed points."""
    new = ref[:]
    non_fixed = [i for i in range(N) if new[i] != i]

    if len(non_fixed) >= 4:
        # Pick two random pairs and swap them
        i1 = random.choice(non_fixed)
        j1 = new[i1]
        remaining = [i for i in non_fixed if i != i1 and i != j1]
        i2 = random.choice(remaining)
        j2 = new[i2]

        # Swap: (i1, j1), (i2, j2) -> (i1, i2), (j1, j2)
        new[i1], new[i2] = i2, i1
        new[j1], new[j2] = j2, j1

    return new

def hill_climb(constraints, max_iter=5000000, sample_size=500):
    """Hill climbing search."""
    print(f"Hill climbing with {len(constraints)} constraints")
    print(f"Using sample size {sample_size} for scoring")

    # Initialize
    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)
    Ref = generate_random_reflector()

    current_score = count_correct(RX, RY, RZ, Ref, constraints, sample_size)
    best_score = current_score
    best_solution = (RX[:], RY[:], RZ[:], Ref[:])

    no_improve = 0

    for iteration in range(max_iter):
        # Pick what to mutate
        which = random.randint(0, 3)

        if which == 0:
            new_RX = mutate_rotor(RX)
            new_score = count_correct(new_RX, RY, RZ, Ref, constraints, sample_size)
            if new_score >= current_score:
                RX = new_RX
                current_score = new_score
        elif which == 1:
            new_RY = mutate_rotor(RY)
            new_score = count_correct(RX, new_RY, RZ, Ref, constraints, sample_size)
            if new_score >= current_score:
                RY = new_RY
                current_score = new_score
        elif which == 2:
            new_RZ = mutate_rotor(RZ)
            new_score = count_correct(RX, RY, new_RZ, Ref, constraints, sample_size)
            if new_score >= current_score:
                RZ = new_RZ
                current_score = new_score
        else:
            new_Ref = mutate_reflector(Ref)
            new_score = count_correct(RX, RY, RZ, new_Ref, constraints, sample_size)
            if new_score >= current_score:
                Ref = new_Ref
                current_score = new_score

        if current_score > best_score:
            best_score = current_score
            best_solution = (RX[:], RY[:], RZ[:], Ref[:])
            no_improve = 0

            # Full verification
            full_score = count_correct(RX, RY, RZ, Ref, constraints)
            print(f"Iter {iteration}: sample_score={current_score}/{sample_size}, full_score={full_score}/{len(constraints)}")

            if full_score == len(constraints):
                print("SOLUTION FOUND!")
                return best_solution
        else:
            no_improve += 1

        # Restart if stuck
        if no_improve > 100000:
            print(f"  Restart at {iteration}")
            random.shuffle(RX)
            random.shuffle(RY)
            random.shuffle(RZ)
            Ref = generate_random_reflector()
            current_score = count_correct(RX, RY, RZ, Ref, constraints, sample_size)
            no_improve = 0

    return best_solution

def format_flag(RX, RY, RZ, Ref):
    x_str = ''.join(chr_idx(r) for r in RX)
    y_str = ''.join(chr_idx(r) for r in RY)
    z_str = ''.join(chr_idx(r) for r in RZ)

    pairs = []
    seen = set()
    for i in range(N):
        if i not in seen and Ref[i] != i:
            j = Ref[i]
            pairs.append((chr_idx(min(i,j)), chr_idx(max(i,j))))
            seen.add(i)
            seen.add(j)
    pairs.sort()

    return f"uoftctf{{{x_str}_{y_str}_{z_str}_{'_'.join(''.join(p) for p in pairs)}}}"

def main():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    print("\n=== Building Constraints ===")
    constraints = build_constraints(days, sample_pt, sample_ct)
    print(f"Built {len(constraints)} constraints")

    print("\n=== Hill Climbing Search ===")
    result = hill_climb(constraints, max_iter=2000000, sample_size=200)

    if result:
        RX, RY, RZ, Ref = result
        full_score = count_correct(RX, RY, RZ, Ref, constraints)
        print(f"\nFinal score: {full_score}/{len(constraints)}")

        if full_score == len(constraints):
            print("\n" + "="*50)
            print("SOLUTION FOUND!")
            print("="*50)
            print(f"RX: {''.join(chr_idx(r) for r in RX)}")
            print(f"RY: {''.join(chr_idx(r) for r in RY)}")
            print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
            print(f"\nFLAG: {format_flag(RX, RY, RZ, Ref)}")

if __name__ == "__main__":
    random.seed(42)
    main()
