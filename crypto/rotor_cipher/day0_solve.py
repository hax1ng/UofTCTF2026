#!/usr/bin/env python3
"""
Solve using Day 0 log data (600 pairs) for scoring.
Much more data than sample, harder to get false positives.
"""

import random
import time
import re
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Parse just day 0 from log
def parse_day0():
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()

    day_pattern = r"0: rotor: \['([A-Z])', '([A-Z])', '([A-Z])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]"

    messages = []
    in_day0 = False
    for line in lines:
        line = line.strip()
        match = re.match(day_pattern, line)
        if match:
            in_day0 = True
            rotor_order = [match.group(1), match.group(2), match.group(3)]
            pb_str = match.group(4)
            settings = [match.group(5), match.group(6), match.group(7)]
            pb_pairs = []
            pair_matches = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            for a, b in pair_matches:
                pb_pairs.append((a, b))
            continue
        if in_day0:
            if re.match(r"\d+: rotor:", line):  # Next day
                break
            msg_match = re.match(r"\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if msg_match:
                messages.append((msg_match.group(1), msg_match.group(2)))

    return rotor_order, pb_pairs, settings, messages

rotor_order, pb_pairs, settings, messages = parse_day0()
print(f"Day 0: {len(messages)} messages, order={rotor_order}, settings={settings}")

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

def create_plugboard(pairs):
    pb = list(range(N))
    for a, b in pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

sample_pb = create_plugboard(sample_pb_pairs)
day0_pb = create_plugboard(pb_pairs)
day0_settings = [idx(s) for s in settings]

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

def day0_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch):
    """Score against day 0 log data."""
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    # Day 0 order is rotor_order, e.g., ['Y', 'Z', 'X']
    rotor_map = {'X': (RX, rx_inv), 'Y': (RY, ry_inv), 'Z': (RZ, rz_inv)}
    notch_map = {'X': x_notch, 'Y': y_notch, 'Z': z_notch}

    r1, ri1 = rotor_map[rotor_order[0]]
    r2, ri2 = rotor_map[rotor_order[1]]
    r3, ri3 = rotor_map[rotor_order[2]]
    notches = [notch_map[rotor_order[0]], notch_map[rotor_order[1]]]

    total = 0
    for pt, ct in messages:
        positions = get_positions(notches, day0_settings, 6)
        for i, (p1, p2, p3) in enumerate(positions):
            c = day0_pb[idx(pt[i])]
            c = rotor_at_pos(r1, p1, c)
            c = rotor_at_pos(r2, p2, c)
            c = rotor_at_pos(r3, p3, c)
            c = Ref[c]
            c = rotor_inv_at_pos(ri3, p3, c)
            c = rotor_inv_at_pos(ri2, p2, c)
            c = rotor_inv_at_pos(ri1, p1, c)
            c = day0_pb[c]
            if c == idx(ct[i]):
                total += 1
    return total

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    positions = get_positions([x_notch, y_notch],
                             [idx('O'), idx('J'), idx('B')], 35)
    matches = 0
    for i, (p1, p2, p3) in enumerate(positions):
        c = sample_pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, p1, c)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        c = Ref[c]
        c = rotor_inv_at_pos(inverse(RZ), p3, c)
        c = rotor_inv_at_pos(inverse(RY), p2, c)
        c = rotor_inv_at_pos(inverse(RX), p1, c)
        c = sample_pb[c]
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
    seed, max_time = args
    random.seed(seed)

    best_log = 0
    best_sample = 0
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
        x_notch = random.randint(0, N-1)
        y_notch = random.randint(0, N-1)
        z_notch = random.randint(0, N-1)
        Ref = random_reflector_2fixed(f1, f2)

        log_s = day0_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch)

        no_improve = 0
        while no_improve < 3000:
            choice = random.random()

            if choice < 0.30:
                new_RX = mutate_perm(RX)
                new_log = day0_score(new_RX, RY, RZ, Ref, x_notch, y_notch, z_notch)
                if new_log >= log_s:
                    RX = new_RX
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            elif choice < 0.50:
                new_RY = mutate_perm(RY)
                new_log = day0_score(RX, new_RY, RZ, Ref, x_notch, y_notch, z_notch)
                if new_log >= log_s:
                    RY = new_RY
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            elif choice < 0.70:
                new_RZ = mutate_perm(RZ)
                new_log = day0_score(RX, RY, new_RZ, Ref, x_notch, y_notch, z_notch)
                if new_log >= log_s:
                    RZ = new_RZ
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            elif choice < 0.85:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_log = day0_score(RX, RY, RZ, new_Ref, x_notch, y_notch, z_notch)
                if new_log >= log_s:
                    Ref = new_Ref
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            else:
                new_xn = random.randint(0, N-1)
                new_yn = random.randint(0, N-1)
                new_zn = random.randint(0, N-1)
                new_log = day0_score(RX, RY, RZ, Ref, new_xn, new_yn, new_zn)
                if new_log >= log_s:
                    x_notch, y_notch, z_notch = new_xn, new_yn, new_zn
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1

            if log_s == 600:
                sample_s = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
                return (log_s, sample_s, RX[:], RY[:], RZ[:], Ref[:],
                       x_notch, y_notch, z_notch, f1, f2)

        if log_s > best_log:
            best_log = log_s
            sample_s = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
            best_sample = sample_s
            best_config = (log_s, sample_s, RX[:], RY[:], RZ[:], Ref[:],
                          x_notch, y_notch, z_notch, f1, f2)

    return best_config

def main():
    print("=== Day 0 Log Scoring (600 pairs) ===", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers", flush=True)

    start = time.time()
    best_log = 0
    best_sample = 0
    best_result = None

    batch = 0
    while time.time() - start < 600:
        tasks = [(int(time.time() * 1000000) + i + batch * 10000, 60) for i in range(ncpu)]

        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)

        for result in results:
            if result:
                log_s, sample_s = result[0], result[1]
                if log_s > best_log:
                    best_log = log_s
                    best_sample = sample_s
                    best_result = result
                    x_n, y_n, z_n = result[6], result[7], result[8]
                    f1, f2 = result[9], result[10]
                    print(f"Batch {batch}: log={log_s}/600, sample={sample_s}/35 "
                          f"notches=({chr_idx(x_n)},{chr_idx(y_n)},{chr_idx(z_n)}) "
                          f"fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

                    if log_s == 600 and sample_s == 35:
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

        batch += 1
        if batch % 2 == 0:
            print(f"Batch {batch}: best log={best_log}/600, sample={best_sample}/35 ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        print(f"Best: log={best_log}/600, sample={best_sample}/35")

if __name__ == "__main__":
    main()
