#!/usr/bin/env python3
"""
Search with Z notch fixed at C, enumerate X and Y notch combinations.
"""

import random
import time
import re
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Parse log
def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()

    day_pattern = r"(\d+): rotor: \['([A-Z])', '([A-Z])', '([A-Z])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]"

    days = []
    current_day = None
    for line in lines:
        line = line.strip()
        match = re.match(day_pattern, line)
        if match:
            if current_day:
                days.append(current_day)
            rotor_order = [match.group(2), match.group(3), match.group(4)]
            pb_str = match.group(5)
            settings = [match.group(6), match.group(7), match.group(8)]
            pb_pairs = []
            pair_matches = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            for a, b in pair_matches:
                pb_pairs.append((a, b))
            pb = list(range(N))
            for a, b in pb_pairs:
                pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
            current_day = {
                'order': rotor_order,
                'pb': pb,
                'settings': [idx(s) for s in settings],
                'messages': []
            }
        else:
            msg_match = re.match(r"\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if msg_match and current_day:
                pt = [idx(c) for c in msg_match.group(1)]
                ct = [idx(c) for c in msg_match.group(2)]
                current_day['messages'].append((pt, ct))

    if current_day:
        days.append(current_day)
    return days

log_days = parse_log()

# Sample data
sample_pt = [idx(c) for c in "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"]
sample_ct = [idx(c) for c in "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"]
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_pb = list(range(N))
for a, b in sample_pb_pairs:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

# Z notch is fixed at C
z_notch = idx('C')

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

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    matches = 0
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
            matches += 1
    return matches

def log_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    rotor_map = {'X': (RX, rx_inv, x_notch),
                 'Y': (RY, ry_inv, y_notch),
                 'Z': (RZ, rz_inv, z_notch)}

    total = 0
    for day in log_days:
        order = day['order']
        r1, ri1, n1 = rotor_map[order[0]]
        r2, ri2, n2 = rotor_map[order[1]]
        r3, ri3, n3 = rotor_map[order[2]]
        notches = [n1, n2]
        pb = day['pb']
        settings = day['settings']
        positions = get_positions(notches, settings, 6)

        for pt, ct in day['messages']:
            for i, (p1, p2, p3) in enumerate(positions):
                c = pb[pt[i]]
                c = rotor_at_pos(r1, p1, c)
                c = rotor_at_pos(r2, p2, c)
                c = rotor_at_pos(r3, p3, c)
                c = Ref[c]
                c = rotor_inv_at_pos(ri3, p3, c)
                c = rotor_inv_at_pos(ri2, p2, c)
                c = rotor_inv_at_pos(ri1, p1, c)
                c = pb[c]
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

def mutate_perm(p, n=1):
    new = p[:]
    for _ in range(n):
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

def worker(args):
    x_notch, y_notch, seed, max_time = args
    random.seed(seed)

    best_sample = 0
    best_log = 0
    best_config = None
    start = time.time()

    while time.time() - start < max_time:
        f1, f2 = sorted(random.sample(range(N), 2))
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        Ref = random_reflector_2fixed(f1, f2)

        s_score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

        no_improve = 0
        while no_improve < 5000:
            choice = random.random()

            if choice < 0.35:
                new_RX = mutate_perm(RX)
                new_s = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                if new_s >= s_score:
                    RX = new_RX
                    no_improve = 0 if new_s > s_score else no_improve + 1
                    s_score = new_s
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                new_s = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                if new_s >= s_score:
                    RY = new_RY
                    no_improve = 0 if new_s > s_score else no_improve + 1
                    s_score = new_s
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_s = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                if new_s >= s_score:
                    RZ = new_RZ
                    no_improve = 0 if new_s > s_score else no_improve + 1
                    s_score = new_s
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_s = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_s >= s_score:
                    Ref = new_Ref
                    no_improve = 0 if new_s > s_score else no_improve + 1
                    s_score = new_s
                else:
                    no_improve += 1

            if s_score == 35:
                l_score = log_score(RX, RY, RZ, Ref, x_notch, y_notch)
                if l_score == 6000:
                    return (s_score, l_score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
                if l_score > best_log:
                    best_log = l_score
                    best_sample = s_score
                    best_config = (s_score, l_score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

        if s_score > best_sample or (s_score == best_sample and log_score(RX, RY, RZ, Ref, x_notch, y_notch) > best_log):
            l_score = log_score(RX, RY, RZ, Ref, x_notch, y_notch)
            if s_score > best_sample or l_score > best_log:
                best_sample = s_score
                best_log = l_score
                best_config = (s_score, l_score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

    return best_config

def main():
    print("=== Notch Enumeration Search ===", flush=True)
    print(f"Z notch fixed at C, searching X and Y notches", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers", flush=True)

    start = time.time()
    best_sample = 0
    best_log = 0
    best_result = None

    # Generate all notch combinations
    notch_combos = [(x, y) for x in range(N) for y in range(N)]
    random.shuffle(notch_combos)  # Randomize order

    batch_size = ncpu
    for batch_idx in range(0, len(notch_combos), batch_size):
        if time.time() - start > 600:
            break

        batch = notch_combos[batch_idx:batch_idx + batch_size]
        tasks = [(x, y, int(time.time() * 1000000) + i, 30)
                 for i, (x, y) in enumerate(batch)]

        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)

        for result in results:
            if result:
                s_score, l_score = result[0], result[1]
                if s_score > best_sample or (s_score == best_sample and l_score > best_log):
                    best_sample = s_score
                    best_log = l_score
                    best_result = result
                    x_n, y_n = result[6], result[7]
                    f1, f2 = result[8], result[9]
                    print(f"Notch ({chr_idx(x_n)},{chr_idx(y_n)}): sample={s_score}/35, log={l_score}/6000 "
                          f"fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

                    if s_score == 35 and l_score == 6000:
                        RX, RY, RZ, Ref = result[2], result[3], result[4], result[5]
                        rx_str = ''.join(chr_idx(r) for r in RX)
                        ry_str = ''.join(chr_idx(r) for r in RY)
                        rz_str = ''.join(chr_idx(r) for r in RZ)
                        pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                       for i in range(N) if i < Ref[i]])
                        ref_str = '_'.join(''.join(p) for p in pairs)
                        print(f"\nRX: {rx_str}")
                        print(f"RY: {ry_str}")
                        print(f"RZ: {rz_str}")
                        print(f"Ref: {pairs}")
                        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                        return

        if batch_idx % (batch_size * 5) == 0:
            pct_done = 100 * batch_idx / len(notch_combos)
            print(f"Progress: {pct_done:.1f}%, best sample={best_sample}/35, log={best_log}/6000 ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        print(f"Best: sample={best_sample}/35, log={best_log}/6000")

if __name__ == "__main__":
    main()
