#!/usr/bin/env python3
"""
Simulated annealing with full encryption constraints.
Use ALL data points to score candidates.
"""

import numpy as np
import string
import re
from collections import defaultdict
import random
import math
import time

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

class FastRotor:
    """Fast rotor using numpy for vectorized operations."""
    def __init__(self, perm, pos):
        self.perm = np.array(perm)
        self.inv = np.zeros(N, dtype=int)
        for i, p in enumerate(perm):
            self.inv[p] = i
        self.pos = pos

    def forward(self, x):
        entry = (x + self.pos) % N
        return (self.perm[entry] - self.pos) % N

    def backward(self, y):
        entry = (y + self.pos) % N
        return (self.inv[entry] - self.pos) % N

def encrypt_char(x, rotors, ref, order, positions):
    """Encrypt a single character (after plugboard)."""
    y = x

    # Forward through rotors
    for i, name in enumerate(order):
        r = rotors[name]
        r.pos = positions[i]
        y = r.forward(y)

    # Reflector
    y = ref[y]

    # Backward through rotors
    for i in range(len(order) - 1, -1, -1):
        name = order[i]
        r = rotors[name]
        r.pos = positions[i]
        y = r.backward(y)

    return y

def parse_log(filename):
    with open(filename, 'r') as f:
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
    return sample_pt, sample_ct, days

def build_constraints(days, sample_pt, sample_ct):
    """Build all encryption constraints."""
    constraints = []

    # Sample constraints
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        constraints.append({
            'pt_inner': pb[idx(sample_pt[i])],
            'ct_inner': pb[idx(sample_ct[i])],
            'order': ['X', 'Y', 'Z'],
            'positions': [x_pos, idx('J'), idx('B')]
        })

    # Day constraints
    for day in days:
        order = day['rotor_order']
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                constraints.append({
                    'pt_inner': pb[idx(msg[pos])],
                    'ct_inner': pb[idx(ct[pos])],
                    'order': order,
                    'positions': [r1_pos, idx(setting[1]), idx(setting[2])]
                })

    return constraints

def count_errors(RX, RY, RZ, Ref, constraints, sample_size=500):
    """Count encryption errors on a sample of constraints."""
    rotors = {
        'X': FastRotor(RX, 0),
        'Y': FastRotor(RY, 0),
        'Z': FastRotor(RZ, 0)
    }

    # Sample constraints if too many
    if len(constraints) > sample_size:
        sample = random.sample(constraints, sample_size)
    else:
        sample = constraints

    errors = 0
    for c in sample:
        actual = encrypt_char(c['pt_inner'], rotors, Ref, c['order'], c['positions'])
        if actual != c['ct_inner']:
            errors += 1

    return errors

def random_permutation():
    p = list(range(N))
    random.shuffle(p)
    return p

def random_reflector():
    """Generate random reflector with 2 fixed points."""
    fixed = random.sample(range(N), 2)
    remaining = [i for i in range(N) if i not in fixed]
    random.shuffle(remaining)

    ref = list(range(N))
    for i in range(0, len(remaining), 2):
        a, b = remaining[i], remaining[i+1]
        ref[a] = b
        ref[b] = a

    return ref

def mutate_perm(p):
    """Swap two elements."""
    p = p[:]
    i, j = random.sample(range(N), 2)
    p[i], p[j] = p[j], p[i]
    return p

def mutate_reflector(ref):
    """Mutate reflector while keeping involution property."""
    ref = ref[:]

    # Find two different swaps and exchange
    pairs = []
    for i in range(N):
        if ref[i] > i:
            pairs.append((i, ref[i]))

    if len(pairs) >= 2:
        # Pick two pairs and re-pair them
        (a, b), (c, d) = random.sample(pairs, 2)

        # Option 1: (a,c), (b,d)
        # Option 2: (a,d), (b,c)
        if random.random() < 0.5:
            ref[a], ref[c] = c, a
            ref[b], ref[d] = d, b
        else:
            ref[a], ref[d] = d, a
            ref[b], ref[c] = c, b

    return ref

def simulated_annealing(constraints, max_time=300):
    """Simulated annealing search."""
    print(f"Starting SA with {len(constraints)} constraints")

    # Initialize randomly
    RX = random_permutation()
    RY = random_permutation()
    RZ = random_permutation()
    Ref = random_reflector()

    current_errors = count_errors(RX, RY, RZ, Ref, constraints)
    best_errors = current_errors
    best_solution = (RX[:], RY[:], RZ[:], Ref[:])

    temperature = 100.0
    cooling_rate = 0.9999
    iterations = 0

    start_time = time.time()

    while time.time() - start_time < max_time:
        iterations += 1

        # Pick which component to mutate
        which = random.randint(0, 3)

        if which == 0:
            new_RX = mutate_perm(RX)
            new_errors = count_errors(new_RX, RY, RZ, Ref, constraints)
        elif which == 1:
            new_RY = mutate_perm(RY)
            new_errors = count_errors(RX, new_RY, RZ, Ref, constraints)
        elif which == 2:
            new_RZ = mutate_perm(RZ)
            new_errors = count_errors(RX, RY, new_RZ, Ref, constraints)
        else:
            new_Ref = mutate_reflector(Ref)
            new_errors = count_errors(RX, RY, RZ, new_Ref, constraints)

        # Accept or reject
        delta = new_errors - current_errors
        if delta < 0 or random.random() < math.exp(-delta / temperature):
            if which == 0:
                RX = new_RX
            elif which == 1:
                RY = new_RY
            elif which == 2:
                RZ = new_RZ
            else:
                Ref = new_Ref
            current_errors = new_errors

            if current_errors < best_errors:
                best_errors = current_errors
                best_solution = (RX[:], RY[:], RZ[:], Ref[:])
                print(f"Iter {iterations}: {best_errors} errors (temp={temperature:.4f})")

                if best_errors == 0:
                    print("FOUND SOLUTION!")
                    return best_solution

        temperature *= cooling_rate

        # Reheat occasionally
        if iterations % 50000 == 0 and temperature < 1.0:
            temperature = 10.0
            print(f"Reheating at iter {iterations}")

    return best_solution

def verify_solution(RX, RY, RZ, Ref, constraints):
    """Full verification on all constraints."""
    errors = count_errors(RX, RY, RZ, Ref, constraints, sample_size=len(constraints))
    return errors == 0

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    constraints = build_constraints(days, sample_pt, sample_ct)

    print(f"Built {len(constraints)} constraints")

    # Run SA
    solution = simulated_annealing(constraints, max_time=120)

    RX, RY, RZ, Ref = solution
    errors = count_errors(RX, RY, RZ, Ref, constraints, sample_size=len(constraints))

    print(f"\nFinal: {errors}/{len(constraints)} errors")

    if errors == 0:
        print("\n=== SOLUTION FOUND ===")
        print(f"RX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

        # Format reflector
        pairs = []
        for i in range(N):
            if Ref[i] > i:
                pairs.append((i, Ref[i]))
        pairs.sort()
        fixed = [i for i in range(N) if Ref[i] == i]

        print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in pairs]}")
        print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")

if __name__ == "__main__":
    main()
