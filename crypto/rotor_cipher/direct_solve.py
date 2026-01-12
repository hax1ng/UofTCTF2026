#!/usr/bin/env python3
"""
Direct solver: enumerate discrete params, use known positions to constrain rotors.

Key insight: For each (fixed_points, notches) pair, we know EXACTLY what
positions the rotors are at for each character in the sample. Use this
to derive direct constraints.
"""

import random
import time
import re
from itertools import combinations
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

# Parse log for day 3 (XYZ order)
def parse_day3():
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()
    day_pattern = r"3: rotor: \['X', 'Y', 'Z'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]"
    messages = []
    in_day3 = False
    pb = None
    settings = None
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
print(f"Day 3: {len(day3_messages)} messages, settings={[chr_idx(s) for s in day3_settings]}")

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_positions(notches, starts, length):
    positions = []
    pos = list(starts)
    x_notch, y_notch = notches
    for _ in range(length):
        was1 = (pos[0] == x_notch)
        pos[0] = (pos[0] + 1) % N
        if was1:
            was2 = (pos[1] == y_notch)
            pos[1] = (pos[1] + 1) % N
            if was2:
                pos[2] = (pos[2] + 1) % N
        positions.append(tuple(pos))
    return positions

def combined_score(RX, RY, RZ, Ref, notches):
    """Score against sample + day3."""
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    matches = 0

    # Sample
    positions = get_positions(notches, sample_settings, 35)
    for i, (p1, p2, p3) in enumerate(positions):
        c = sample_pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, p1, c)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, p3, c)
        c = rotor_inv_at_pos(ry_inv, p2, c)
        c = rotor_inv_at_pos(rx_inv, p1, c)
        c = sample_pb[c]
        if c == idx(sample_ct[i]):
            matches += 1

    # Day 3
    positions = get_positions(notches, day3_settings, 6)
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
                matches += 1

    return matches

TOTAL = 35 + len(day3_messages) * 6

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

def hill_climb_worker(args):
    """Hill climb with fixed (f1, f2, notches)."""
    f1, f2, x_notch, y_notch, seed, max_iters = args
    random.seed(seed)
    notches = [x_notch, y_notch]

    best_score = 0
    best_config = None

    for restart in range(5):
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        Ref = random_reflector_2fixed(f1, f2)

        score = combined_score(RX, RY, RZ, Ref, notches)
        no_improve = 0

        while no_improve < max_iters:
            choice = random.random()

            if choice < 0.30:
                new_RX = mutate_perm(RX, 2 if no_improve < max_iters//2 else 1)
                new_score = combined_score(new_RX, RY, RZ, Ref, notches)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.50:
                new_RY = mutate_perm(RY, 2 if no_improve < max_iters//2 else 1)
                new_score = combined_score(RX, new_RY, RZ, Ref, notches)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.70:
                new_RZ = mutate_perm(RZ, 2 if no_improve < max_iters//2 else 1)
                new_score = combined_score(RX, RY, new_RZ, Ref, notches)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2, 2 if no_improve < max_iters//2 else 1)
                new_score = combined_score(RX, RY, RZ, new_Ref, notches)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1

            if score == TOTAL:
                return (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

    return best_config

def main():
    print(f"=== Direct Solver ===")
    print(f"Total pairs: {TOTAL}\n")

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n")

    start = time.time()
    best_score = 0
    best_result = None

    # Try all fixed point pairs
    fixed_pairs = list(combinations(range(N), 2))

    # Prioritize some promising pairs based on previous runs
    promising = [(idx('O'), idx('W')), (idx('E'), idx('W')), (idx('X'), idx('Z'))]
    for p in promising:
        if p in fixed_pairs:
            fixed_pairs.remove(p)
            fixed_pairs.insert(0, p)

    for fp_idx, (f1, f2) in enumerate(fixed_pairs):
        if time.time() - start > 1200:
            break

        # Try all notch combinations
        tasks = []
        for xn in range(N):
            for yn in range(N):
                tasks.append((f1, f2, xn, yn, int(time.time()*1000000)+xn*26+yn, 2000))

        with Pool(ncpu) as pool:
            results = pool.map(hill_climb_worker, tasks)

        for result in results:
            if result and result[0] > best_score:
                best_score = result[0]
                best_result = result
                pct = 100 * best_score / TOTAL
                x_n, y_n = result[5], result[6]
                print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)}): "
                      f"{best_score}/{TOTAL} ({pct:.1f}%)", flush=True)

                if best_score == TOTAL:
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

        print(f"Fixed pair {fp_idx+1}/325 ({chr_idx(f1)},{chr_idx(f2)}): best={best_score}/{TOTAL} ({100*best_score/TOTAL:.1f}%) [{time.time()-start:.1f}s]", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===")
    if best_result:
        print(f"Best: {best_score}/{TOTAL} ({100*best_score/TOTAL:.1f}%)")
        x_n, y_n = best_result[5], best_result[6]
        f1, f2 = best_result[7], best_result[8]
        print(f"Fixed: ({chr_idx(f1)},{chr_idx(f2)}), Notch: ({chr_idx(x_n)},{chr_idx(y_n)})")

if __name__ == "__main__":
    main()
