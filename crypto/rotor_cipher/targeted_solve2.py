#!/usr/bin/env python3
"""
Targeted solver with fixed constraint checking.
"""

import random
import time
from itertools import combinations

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

SELF_ENC = [(3, idx('Q')), (19, idx('B')), (27, idx('E'))]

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

def compute_rotor_outputs(RX, RY, RZ, x_notch, y_notch):
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)
    outputs = []
    for pos_idx, letter in SELF_ENC:
        x_pos, y_pos, z_pos = positions[pos_idx]
        c = letter
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        outputs.append(c)
    return outputs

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

print("=== Targeted Solver v2 ===", flush=True)

best_score = 0
best_config = None
start = time.time()

for trial in range(1000):
    if time.time() - start > 180:
        break

    f1, f2 = random.sample(range(N), 2)
    if f1 > f2:
        f1, f2 = f2, f1

    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)

    # Find valid notch pair
    for x_notch in range(N):
        for y_notch in range(N):
            outputs = compute_rotor_outputs(RX, RY, RZ, x_notch, y_notch)
            if len(set(outputs)) <= 2 and set(outputs) <= {f1, f2}:
                Ref = random_reflector_2fixed(f1, f2)
                score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

                no_improve = 0
                while no_improve < 2500:
                    choice = random.random()

                    if choice < 0.4:
                        new_RX = mutate_perm(RX)
                        new_outputs = compute_rotor_outputs(new_RX, RY, RZ, x_notch, y_notch)
                        if len(set(new_outputs)) <= 2 and set(new_outputs) <= {f1, f2}:
                            new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                            if new_score >= score:
                                RX = new_RX
                                no_improve = 0 if new_score > score else no_improve + 1
                                score = new_score
                            else:
                                no_improve += 1
                        else:
                            no_improve += 1
                    elif choice < 0.6:
                        new_RY = mutate_perm(RY)
                        new_outputs = compute_rotor_outputs(RX, new_RY, RZ, x_notch, y_notch)
                        if len(set(new_outputs)) <= 2 and set(new_outputs) <= {f1, f2}:
                            new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                            if new_score >= score:
                                RY = new_RY
                                no_improve = 0 if new_score > score else no_improve + 1
                                score = new_score
                            else:
                                no_improve += 1
                        else:
                            no_improve += 1
                    elif choice < 0.8:
                        new_RZ = mutate_perm(RZ)
                        new_outputs = compute_rotor_outputs(RX, RY, new_RZ, x_notch, y_notch)
                        if len(set(new_outputs)) <= 2 and set(new_outputs) <= {f1, f2}:
                            new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                            if new_score >= score:
                                RZ = new_RZ
                                no_improve = 0 if new_score > score else no_improve + 1
                                score = new_score
                            else:
                                no_improve += 1
                        else:
                            no_improve += 1
                    else:
                        new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                        new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                        if new_score >= score:
                            Ref = new_Ref
                            no_improve = 0 if new_score > score else no_improve + 1
                            score = new_score
                        else:
                            no_improve += 1

                    if score == 35:
                        break

                if score > best_score:
                    best_score = score
                    best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
                    print(f"New best: {score}/35 at X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

                if score == 35:
                    break
        if best_score == 35:
            break
    if best_score == 35:
        break

print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
if best_config:
    RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_config
    print(f"Best: {best_score}/35")
    rx_str = ''.join(chr_idx(r) for r in RX)
    ry_str = ''.join(chr_idx(r) for r in RY)
    rz_str = ''.join(chr_idx(r) for r in RZ)
    print(f"RX: {rx_str}")
    print(f"RY: {ry_str}")
    print(f"RZ: {rz_str}")
    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                   for i in range(N) if i < Ref[i]])
    print(f"Ref: {pairs}")

    if best_score == 35:
        ref_str = '_'.join(''.join(p) for p in pairs)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
