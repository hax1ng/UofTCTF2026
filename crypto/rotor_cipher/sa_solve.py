#!/usr/bin/env python3
"""
Simulated annealing solver to escape local optima.
"""

import random
import time
import math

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

print("=== Simulated Annealing Solver ===", flush=True)

best_score = 0
best_config = None
start = time.time()

for trial in range(100):
    if time.time() - start > 300:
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

    for x_notch in range(N):
        for y_notch in range(N):
            Ref = random_reflector_2fixed(f1, f2)
            score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

            T = 5.0
            T_min = 0.001
            cooling = 0.999

            local_best = score
            local_best_config = (RX[:], RY[:], RZ[:], Ref[:])

            iterations = 0
            while T > T_min and iterations < 20000:
                iterations += 1

                choice = random.random()
                if choice < 0.4:
                    new_RX = mutate_perm(RX)
                    new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                    delta = new_score - score
                    if delta > 0 or random.random() < math.exp(delta / T):
                        RX = new_RX
                        score = new_score
                elif choice < 0.6:
                    new_RY = mutate_perm(RY)
                    new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                    delta = new_score - score
                    if delta > 0 or random.random() < math.exp(delta / T):
                        RY = new_RY
                        score = new_score
                elif choice < 0.8:
                    new_RZ = mutate_perm(RZ)
                    new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                    delta = new_score - score
                    if delta > 0 or random.random() < math.exp(delta / T):
                        RZ = new_RZ
                        score = new_score
                else:
                    new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                    new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                    delta = new_score - score
                    if delta > 0 or random.random() < math.exp(delta / T):
                        Ref = new_Ref
                        score = new_score

                if score > local_best:
                    local_best = score
                    local_best_config = (RX[:], RY[:], RZ[:], Ref[:])

                T *= cooling

                if score == 35:
                    break

            if local_best > best_score:
                best_score = local_best
                RX, RY, RZ, Ref = local_best_config
                best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
                print(f"New best: {best_score}/35 at X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

            if best_score == 35:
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
