#!/usr/bin/env python3
"""
Weighted solver prioritizing log data.
Log has 6000 pairs vs sample's 35, so weight log much higher.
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
print(f"Loaded {len(log_days)} days, {sum(len(d['messages']) for d in log_days)} messages")

# Use only first 2 days for faster scoring (1200 pairs)
log_days = log_days[:2]
LOG_PAIRS = sum(len(d['messages']) * 6 for d in log_days)
print(f"Using first 2 days: {LOG_PAIRS} pairs")

# Sample data
sample_pt = [idx(c) for c in "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"]
sample_ct = [idx(c) for c in "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"]
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_pb = list(range(N))
for a, b in sample_pb_pairs:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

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

def weighted_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    rotor_map = {'X': (RX, rx_inv, x_notch),
                 'Y': (RY, ry_inv, y_notch),
                 'Z': (RZ, rz_inv, z_notch)}

    # Sample score (weighted x100)
    sample_matches = 0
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
            sample_matches += 1

    # Log score
    log_matches = 0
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
                    log_matches += 1

    # Weight sample matches higher (x100) since sample is the primary constraint
    return sample_matches * 100 + log_matches, sample_matches, log_matches

MAX_SCORE = 35 * 100 + LOG_PAIRS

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

    best_score = 0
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
        x_notch = random.randint(0, N-1)
        y_notch = random.randint(0, N-1)
        z_notch = random.randint(0, N-1)
        Ref = random_reflector_2fixed(f1, f2)

        score, s_match, l_match = weighted_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch)

        no_improve = 0
        while no_improve < 5000:
            choice = random.random()

            if choice < 0.30:
                new_RX = mutate_perm(RX)
                new_score, new_s, new_l = weighted_score(new_RX, RY, RZ, Ref, x_notch, y_notch, z_notch)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score, s_match, l_match = new_score, new_s, new_l
                else:
                    no_improve += 1
            elif choice < 0.50:
                new_RY = mutate_perm(RY)
                new_score, new_s, new_l = weighted_score(RX, new_RY, RZ, Ref, x_notch, y_notch, z_notch)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score, s_match, l_match = new_score, new_s, new_l
                else:
                    no_improve += 1
            elif choice < 0.70:
                new_RZ = mutate_perm(RZ)
                new_score, new_s, new_l = weighted_score(RX, RY, new_RZ, Ref, x_notch, y_notch, z_notch)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score, s_match, l_match = new_score, new_s, new_l
                else:
                    no_improve += 1
            elif choice < 0.85:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_score, new_s, new_l = weighted_score(RX, RY, RZ, new_Ref, x_notch, y_notch, z_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score, s_match, l_match = new_score, new_s, new_l
                else:
                    no_improve += 1
            else:
                new_xn = random.randint(0, N-1)
                new_yn = random.randint(0, N-1)
                new_zn = random.randint(0, N-1)
                new_score, new_s, new_l = weighted_score(RX, RY, RZ, Ref, new_xn, new_yn, new_zn)
                if new_score >= score:
                    x_notch, y_notch, z_notch = new_xn, new_yn, new_zn
                    no_improve = 0 if new_score > score else no_improve + 1
                    score, s_match, l_match = new_score, new_s, new_l
                else:
                    no_improve += 1

            if s_match == 35 and l_match == LOG_PAIRS:
                return (score, s_match, l_match, RX[:], RY[:], RZ[:], Ref[:],
                       x_notch, y_notch, z_notch, f1, f2)

        if score > best_score:
            best_score = score
            best_sample = s_match
            best_log = l_match
            best_config = (score, s_match, l_match, RX[:], RY[:], RZ[:], Ref[:],
                          x_notch, y_notch, z_notch, f1, f2)

    return best_config

def main():
    print(f"=== Weighted Solver (sample*100 + log) ===", flush=True)
    print(f"Max score: {MAX_SCORE} (35*100 + {LOG_PAIRS})", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers", flush=True)

    start = time.time()
    best_score = 0
    best_sample = 0
    best_log = 0
    best_result = None

    batch = 0
    while time.time() - start < 600:
        tasks = [(int(time.time() * 1000000) + i + batch * 10000, 60) for i in range(ncpu)]

        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)

        for result in results:
            if result and result[0] > best_score:
                best_score = result[0]
                best_sample = result[1]
                best_log = result[2]
                best_result = result
                x_n, y_n, z_n = result[7], result[8], result[9]
                f1, f2 = result[10], result[11]
                print(f"Batch {batch}: {best_score}/{MAX_SCORE} (sample={best_sample}/35, log={best_log}/{LOG_PAIRS}) "
                      f"notches=({chr_idx(x_n)},{chr_idx(y_n)},{chr_idx(z_n)}) fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

                if best_sample == 35 and best_log == LOG_PAIRS:
                    RX, RY, RZ, Ref = result[3], result[4], result[5], result[6]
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
            print(f"Batch {batch}: best {best_score}/{MAX_SCORE} (s={best_sample}, l={best_log}) ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        print(f"Best: sample={best_sample}/35, log={best_log}/{LOG_PAIRS}")

if __name__ == "__main__":
    main()
