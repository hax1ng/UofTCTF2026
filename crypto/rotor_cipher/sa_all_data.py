#!/usr/bin/env python3
"""
Simulated annealing with all XYZ-order data (sample + day3).
Use very slow cooling and many restarts.
"""

import random
import math
import time
import re
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Parse Day 3 from log
def parse_day3():
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()

    day_pattern = r"3: rotor: \['X', 'Y', 'Z'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]"
    messages = []
    in_day3 = False

    for line in lines:
        line = line.strip()
        match = re.match(day_pattern, line)
        if match:
            in_day3 = True
            pb_str = match.group(1)
            settings = [idx(match.group(2)), idx(match.group(3)), idx(match.group(4))]
            pb_pairs = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            pb = list(range(N))
            for a, b in pb_pairs:
                pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
            continue
        if in_day3:
            if re.match(r"\d+: rotor:", line):
                break
            msg_match = re.match(r"\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if msg_match:
                pt = [idx(c) for c in msg_match.group(1)]
                ct = [idx(c) for c in msg_match.group(2)]
                messages.append((pt, ct))

    return pb, settings, messages

day3_pb, day3_settings, day3_messages = parse_day3()

# Sample data
sample_pt = [idx(c) for c in "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"]
sample_ct = [idx(c) for c in "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"]
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

TOTAL_PAIRS = 35 + len(day3_messages) * 6
print(f"Total pairs: {TOTAL_PAIRS}")

def get_positions(notches, starts, length):
    positions = []
    pos = list(starts)
    for _ in range(length):
        was1 = (pos[0] == notches[0])
        pos[0] = (pos[0] + 1) % N
        if was1:
            was2 = (pos[1] == notches[1])
            pos[1] = (pos[1] + 1) % N
            if was2:
                pos[2] = (pos[2] + 1) % N
        positions.append(tuple(pos))
    return positions

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def xyz_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    total = 0

    # Sample
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    for i, (p1, p2, p3) in enumerate(positions):
        c = sample_pb[sample_pt[i]]
        c = rotor_at_pos(RX, p1, c)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, p3, c)
        c = rotor_inv_at_pos(ry_inv, p2, c)
        c = rotor_inv_at_pos(rx_inv, p1, c)
        c = sample_pb[c]
        if c == sample_ct[i]:
            total += 1

    # Day 3
    positions = get_positions([x_notch, y_notch], day3_settings, 6)
    for pt, ct in day3_messages:
        for i, (p1, p2, p3) in enumerate(positions):
            c = day3_pb[pt[i]]
            c = rotor_at_pos(RX, p1, c)
            c = rotor_at_pos(RY, p2, c)
            c = rotor_at_pos(RZ, p3, c)
            c = Ref[c]
            c = rotor_inv_at_pos(rz_inv, p3, c)
            c = rotor_inv_at_pos(ry_inv, p2, c)
            c = rotor_inv_at_pos(rx_inv, p1, c)
            c = day3_pb[c]
            if c == ct[i]:
                total += 1

    return total

def random_reflector_2fixed(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(0, 24, 2):
        a, b = others[i], others[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p, strength=1):
    new = p[:]
    for _ in range(strength):
        i, j = random.sample(range(N), 2)
        new[i], new[j] = new[j], new[i]
    return new

def mutate_ref_2fixed(ref, f1, f2, strength=1):
    new = ref[:]
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    for _ in range(strength):
        if len(pairs) < 2:
            break
        (a, b), (c, d) = random.sample(pairs, 2)
        new[a], new[c] = c, a
        new[b], new[d] = d, b
        pairs = [(i, new[i]) for i in range(N) if i < new[i]]
    return new

def sa_worker(args):
    seed, max_time = args
    random.seed(seed)

    best_score = 0
    best_config = None
    start = time.time()

    while time.time() - start < max_time:
        # Random initial state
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

        score = xyz_score(RX, RY, RZ, Ref, x_notch, y_notch)

        # Simulated annealing
        T = 50.0
        T_min = 0.1
        alpha = 0.9995
        iterations = 0

        while T > T_min and iterations < 50000:
            iterations += 1
            choice = random.random()
            strength = 2 if T > 10 else 1

            if choice < 0.30:
                new_RX = mutate_perm(RX, strength)
                new_score = xyz_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    RX = new_RX
                    score = new_score
            elif choice < 0.50:
                new_RY = mutate_perm(RY, strength)
                new_score = xyz_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    RY = new_RY
                    score = new_score
            elif choice < 0.70:
                new_RZ = mutate_perm(RZ, strength)
                new_score = xyz_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    RZ = new_RZ
                    score = new_score
            elif choice < 0.85:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2, strength)
                new_score = xyz_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    Ref = new_Ref
                    score = new_score
            else:
                new_xn = random.randint(0, N-1)
                new_yn = random.randint(0, N-1)
                new_score = xyz_score(RX, RY, RZ, Ref, new_xn, new_yn)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    x_notch, y_notch = new_xn, new_yn
                    score = new_score

            T *= alpha

            if score == TOTAL_PAIRS:
                return (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

    return best_config

def main():
    print("=== Simulated Annealing (XYZ data) ===", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)

    start = time.time()
    best_score = 0
    best_result = None

    batch = 0
    while time.time() - start < 900:
        tasks = [(int(time.time() * 1000000) + i + batch * 10000, 90) for i in range(ncpu)]

        with Pool(ncpu) as pool:
            results = pool.map(sa_worker, tasks)

        for result in results:
            if result and result[0] > best_score:
                best_score = result[0]
                best_result = result
                x_n, y_n = result[5], result[6]
                f1, f2 = result[7], result[8]
                pct = 100 * best_score / TOTAL_PAIRS
                print(f"Batch {batch}: {best_score}/{TOTAL_PAIRS} ({pct:.1f}%) "
                      f"notch=({chr_idx(x_n)},{chr_idx(y_n)}) fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

                if best_score == TOTAL_PAIRS:
                    RX, RY, RZ, Ref = result[1], result[2], result[3], result[4]
                    rx_str = ''.join(chr_idx(r) for r in RX)
                    ry_str = ''.join(chr_idx(r) for r in RY)
                    rz_str = ''.join(chr_idx(r) for r in RZ)
                    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                   for i in range(N) if i < Ref[i]])
                    ref_str = '_'.join(''.join(p) for p in pairs)
                    print(f"\nSOLUTION FOUND!")
                    print(f"RX: {rx_str}")
                    print(f"RY: {ry_str}")
                    print(f"RZ: {rz_str}")
                    print(f"Ref: {pairs}")
                    print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                    return

        batch += 1
        if batch % 3 == 0:
            print(f"Batch {batch}: best {best_score}/{TOTAL_PAIRS} ({100*best_score/TOTAL_PAIRS:.1f}%) ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        print(f"Best: {best_score}/{TOTAL_PAIRS} ({100*best_score/TOTAL_PAIRS:.1f}%)")

if __name__ == "__main__":
    main()
