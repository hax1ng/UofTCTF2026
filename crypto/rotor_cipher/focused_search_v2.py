#!/usr/bin/env python3
"""
Focused solver using candidate RY and RZ from log analysis.
Intensively search for X and Ref.
"""

import random
import time

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

# Candidate rotors from log analysis
RY_candidate = [idx(c) for c in "EWJPHLXIGCNAZOMDRKFUYSVQTB"]
RZ_candidate = [idx(c) for c in "TZEOYSWVHLRAGMUDIJCPKBNXQF"]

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
        if x_pos == x_notch:
            if y_pos == y_notch:
                z_pos = (z_pos + 1) % N
            y_pos = (y_pos + 1) % N
        x_pos = (x_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

    matches = 0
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

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def random_reflector():
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        ref[letters[i]], ref[letters[i+1]] = letters[i+1], letters[i]
    return ref

def mutate_ref(ref):
    new = ref[:]
    pairs = [(i, new[i]) for i in range(N) if i < new[i]]
    if len(pairs) >= 2:
        (a, b), (c, d) = random.sample(pairs, 2)
        new[a], new[c] = c, a
        new[b], new[d] = d, b
    return new

def intensive_search(x_notch, y_notch, RY, RZ, max_time=60):
    """Intensive search for X and Ref given Y and Z."""
    best_score = 0
    best_config = None

    start = time.time()

    while time.time() - start < max_time:
        RX = random_perm()
        Ref = random_reflector()

        score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

        no_improve = 0
        while no_improve < 2000 and time.time() - start < max_time:
            choice = random.random()

            if choice < 0.7:
                i, j = random.sample(range(N), 2)
                RX[i], RX[j] = RX[j], RX[i]
                new = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
                if new >= score:
                    score = new
                    no_improve = 0 if new > score else no_improve + 1
                else:
                    RX[i], RX[j] = RX[j], RX[i]
                    no_improve += 1
            else:
                new_ref = mutate_ref(Ref)
                new = sample_score(RX, RY, RZ, new_ref, x_notch, y_notch)
                if new >= score:
                    Ref = new_ref
                    score = new
                    no_improve = 0 if new > score else no_improve + 1
                else:
                    no_improve += 1

            if score == 35:
                return score, RX[:], Ref[:]

        if score > best_score:
            best_score = score
            best_config = (score, RX[:], Ref[:])

    return best_config

print("=== Focused Solver (Fixed RY/RZ) ===\n")
print(f"RY: {''.join(chr_idx(r) for r in RY_candidate)}")
print(f"RZ: {''.join(chr_idx(r) for r in RZ_candidate)}")

best_overall = 0
best_result = None

for x_notch in range(N):
    for y_notch in range(N):
        result = intensive_search(x_notch, y_notch, RY_candidate, RZ_candidate, max_time=2)

        if result and result[0] > best_overall:
            best_overall = result[0]
            best_result = (result[0], result[1], RY_candidate, RZ_candidate, result[2], x_notch, y_notch)
            print(f"X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}: {result[0]}/35")

            if result[0] == 35:
                score, RX, RY, RZ, Ref, x_n, y_n = best_result
                print(f"\n*** SOLUTION ***")
                print(f"RX: {''.join(chr_idx(r) for r in RX)}")
                print(f"RY: {''.join(chr_idx(r) for r in RY)}")
                print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
                pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                               for i in range(N) if i < Ref[i]])
                print(f"Ref: {pairs}")
                ref_str = '_'.join(''.join(p) for p in pairs)
                rx_str = ''.join(chr_idx(r) for r in RX)
                ry_str = ''.join(chr_idx(r) for r in RY)
                rz_str = ''.join(chr_idx(r) for r in RZ)
                print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                exit(0)

print(f"\nBest: {best_overall}/35")
