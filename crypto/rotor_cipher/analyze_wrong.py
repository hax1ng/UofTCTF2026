#!/usr/bin/env python3
"""
Analyze which positions are consistently wrong across multiple 30-31/35 solutions.
"""

import random
import time
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_positions(x_notch, y_notch, x_start, y_start, z_start, length):
    positions = []
    x_pos, y_pos, z_pos = x_start, y_start, z_start
    for _ in range(length):
        x_was = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was:
            y_was = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def get_wrong_positions(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)
    wrong = []
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = pb[c]
        if c != idx(sample_ct[i]):
            wrong.append(i)
    return wrong

def random_reflector_2fixed(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(0, 24, 2):
        a, b = others[i], others[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_ref_2fixed(ref, f1, f2):
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

def find_high_score():
    """Find a configuration with 30+ score."""
    while True:
        f1, f2 = sorted(random.sample(range(N), 2))
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        x_notch = random.randint(0, N-1)
        y_notch = random.randint(0, N-1)
        Ref = random_reflector_2fixed(f1, f2)
        
        score = 35 - len(get_wrong_positions(RX, RY, RZ, Ref, x_notch, y_notch))
        
        no_improve = 0
        while no_improve < 5000:
            choice = random.random()
            
            if choice < 0.35:
                new_RX = mutate_perm(RX)
                wrong = get_wrong_positions(new_RX, RY, RZ, Ref, x_notch, y_notch)
                new_score = 35 - len(wrong)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                wrong = get_wrong_positions(RX, new_RY, RZ, Ref, x_notch, y_notch)
                new_score = 35 - len(wrong)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                wrong = get_wrong_positions(RX, RY, new_RZ, Ref, x_notch, y_notch)
                new_score = 35 - len(wrong)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                wrong = get_wrong_positions(RX, RY, RZ, new_Ref, x_notch, y_notch)
                new_score = 35 - len(wrong)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            
            if score >= 30:
                return (RX, RY, RZ, Ref, x_notch, y_notch, f1, f2, get_wrong_positions(RX, RY, RZ, Ref, x_notch, y_notch))

print("=== Analyzing wrong positions across multiple high-score solutions ===\n")

wrong_freq = defaultdict(int)
solutions = []

for i in range(20):
    result = find_high_score()
    RX, RY, RZ, Ref, x_n, y_n, f1, f2, wrong = result
    score = 35 - len(wrong)
    solutions.append((score, wrong, x_n, y_n, f1, f2))
    for w in wrong:
        wrong_freq[w] += 1
    print(f"Solution {i+1}: {score}/35, wrong={wrong}, X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, fixed=({chr_idx(f1)},{chr_idx(f2)})")

print(f"\n=== Wrong position frequency (across {len(solutions)} solutions) ===")
for pos in range(35):
    freq = wrong_freq[pos]
    bar = "*" * (freq * 2)
    letter = sample_pt[pos]
    ct_letter = sample_ct[pos]
    print(f"Pos {pos:2d} ({letter}->{ct_letter}): {freq:2d} {bar}")

print("\n=== Most commonly wrong positions ===")
sorted_wrong = sorted(wrong_freq.items(), key=lambda x: -x[1])
for pos, freq in sorted_wrong[:10]:
    print(f"  Position {pos}: wrong in {freq}/{len(solutions)} solutions ({sample_pt[pos]} -> {sample_ct[pos]})")

print("\n=== Self-encryption positions (should rarely be wrong) ===")
for pos in [3, 19, 27]:
    print(f"  Position {pos}: wrong in {wrong_freq[pos]}/{len(solutions)} ({sample_pt[pos]} -> {sample_ct[pos]})")
