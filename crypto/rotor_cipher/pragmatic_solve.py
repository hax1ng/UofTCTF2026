#!/usr/bin/env python3
"""
Pragmatic solver: find ANY configuration that matches the sample.
Don't assume theoretical constraints - just match the data.
"""

import random
import time
from multiprocessing import Pool, cpu_count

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

def search_worker(args):
    """Single worker for parallel search."""
    seed, x_notch, y_notch, max_time = args
    random.seed(seed)

    best_score = 0
    best_config = None

    start = time.time()

    while time.time() - start < max_time:
        RX = random_perm()
        RY = random_perm()
        RZ = random_perm()
        Ref = random_reflector()

        score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

        # Hill climb
        no_improve = 0
        while no_improve < 500 and time.time() - start < max_time:
            choice = random.randint(0, 3)

            if choice == 0:
                i, j = random.sample(range(N), 2)
                RX[i], RX[j] = RX[j], RX[i]
                new = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
                if new >= score:
                    score = new
                    no_improve = 0 if new > score else no_improve + 1
                else:
                    RX[i], RX[j] = RX[j], RX[i]
                    no_improve += 1
            elif choice == 1:
                i, j = random.sample(range(N), 2)
                RY[i], RY[j] = RY[j], RY[i]
                new = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
                if new >= score:
                    score = new
                    no_improve = 0 if new > score else no_improve + 1
                else:
                    RY[i], RY[j] = RY[j], RY[i]
                    no_improve += 1
            elif choice == 2:
                i, j = random.sample(range(N), 2)
                RZ[i], RZ[j] = RZ[j], RZ[i]
                new = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
                if new >= score:
                    score = new
                    no_improve = 0 if new > score else no_improve + 1
                else:
                    RZ[i], RZ[j] = RZ[j], RZ[i]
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
                return (35, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch)

        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch)

    return best_config

def main():
    print("=== Pragmatic Parallel Solver ===\n")

    # Try all notch combinations
    best_overall = 0
    best_result = None

    # Prioritize based on analysis: X notch affects Y stepping
    notch_combos = [(x, y) for x in range(N) for y in range(N)]
    random.shuffle(notch_combos)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n")

    batch_size = ncpu * 4
    time_per_task = 10  # seconds

    for batch_start in range(0, len(notch_combos), batch_size):
        batch = notch_combos[batch_start:batch_start + batch_size]

        tasks = []
        for i, (x_n, y_n) in enumerate(batch):
            seed = batch_start * 1000 + i + int(time.time())
            tasks.append((seed, x_n, y_n, time_per_task))

        with Pool(ncpu) as pool:
            results = pool.map(search_worker, tasks)

        for result in results:
            if result and result[0] > best_overall:
                best_overall = result[0]
                best_result = result
                score, RX, RY, RZ, Ref, x_n, y_n = result
                print(f"New best: {score}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

                if score == 35:
                    print(f"\n*** SOLUTION FOUND ***")
                    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
                    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
                    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
                    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                   for i in range(N) if i < Ref[i]])
                    print(f"Ref: {pairs}")
                    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")

                    ref_str = '_'.join(''.join(p) for p in pairs)
                    rx_str = ''.join(chr_idx(r) for r in RX)
                    ry_str = ''.join(chr_idx(r) for r in RY)
                    rz_str = ''.join(chr_idx(r) for r in RZ)
                    print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                    return

        print(f"Batch {batch_start//batch_size + 1}: best so far {best_overall}/35")

    print(f"\nFinal best: {best_overall}/35")
    if best_result:
        score, RX, RY, RZ, Ref, x_n, y_n = best_result
        print(f"RX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
        pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                       for i in range(N) if i < Ref[i]])
        print(f"Ref: {pairs}")
        print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")

if __name__ == "__main__":
    main()
