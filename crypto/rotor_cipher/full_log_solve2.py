#!/usr/bin/env python3
"""
Use ALL log data with correct configuration parsing.
Each day has different rotor order, plugboard, and settings.
"""

import random
import time
import re
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Parse the log file properly
def parse_log():
    """Parse log to get full configuration for each day."""
    days = []
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()

    day_pattern = r"(\d+): rotor: \['([A-Z])', '([A-Z])', '([A-Z])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]"

    current_day = None
    for line in lines:
        line = line.strip()
        match = re.match(day_pattern, line)
        if match:
            if current_day:
                days.append(current_day)
            day_idx = int(match.group(1))
            rotor_order = [match.group(2), match.group(3), match.group(4)]
            pb_str = match.group(5)
            settings = [match.group(6), match.group(7), match.group(8)]
            pb_pairs = []
            pair_matches = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            for a, b in pair_matches:
                pb_pairs.append((a, b))
            current_day = {
                'day': day_idx,
                'rotor_order': rotor_order,
                'plugboard': pb_pairs,
                'settings': settings,
                'messages': []
            }
        else:
            msg_match = re.match(r"\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if msg_match and current_day:
                current_day['messages'].append((msg_match.group(1), msg_match.group(2)))

    if current_day:
        days.append(current_day)
    return days

log_days = parse_log()
print(f"Loaded {len(log_days)} days")
total_msgs = sum(len(d['messages']) for d in log_days)
print(f"Total messages: {total_msgs} ({total_msgs * 6} char pairs)")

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

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_positions(notches, starts, length):
    """Get rotor positions for a message.
    notches: [notch1, notch2] for first two rotors
    starts: [start1, start2, start3] for the three rotors
    """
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

def encrypt_char_with_order(c, rotors, rotor_invs, positions, Ref, pb):
    """Encrypt a character with given rotor order and positions."""
    p1, p2, p3 = positions
    r1, r2, r3 = rotors
    ri1, ri2, ri3 = rotor_invs

    c = pb[c]
    c = rotor_at_pos(r1, p1, c)
    c = rotor_at_pos(r2, p2, c)
    c = rotor_at_pos(r3, p3, c)
    c = Ref[c]
    c = rotor_inv_at_pos(ri3, p3, c)
    c = rotor_inv_at_pos(ri2, p2, c)
    c = rotor_inv_at_pos(ri1, p1, c)
    c = pb[c]
    return c

def full_score(RX, RY, RZ, Ref, x_notch, y_notch):
    """Score against all data: sample + log."""
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    rotor_map = {'X': (RX, rx_inv), 'Y': (RY, ry_inv), 'Z': (RZ, rz_inv)}

    total = 0

    # Score sample (order: X, Y, Z; settings: O, J, B)
    positions = get_positions([x_notch, y_notch],
                             [idx('O'), idx('J'), idx('B')], 35)
    for i, pos in enumerate(positions):
        c = encrypt_char_with_order(idx(sample_pt[i]),
                                   [RX, RY, RZ], [rx_inv, ry_inv, rz_inv],
                                   pos, Ref, sample_pb)
        if c == idx(sample_ct[i]):
            total += 1

    # Score log days
    for day in log_days:
        order = day['rotor_order']  # e.g., ['Y', 'Z', 'X']
        r1, ri1 = rotor_map[order[0]]
        r2, ri2 = rotor_map[order[1]]
        r3, ri3 = rotor_map[order[2]]

        # Notches depend on which rotor is in position 1 and 2
        # Notch for X is x_notch, notch for Y is y_notch
        # Z notch is at C (index 2) - verified earlier
        z_notch = idx('C')
        notch_map = {'X': x_notch, 'Y': y_notch, 'Z': z_notch}
        notches = [notch_map[order[0]], notch_map[order[1]]]

        settings = [idx(s) for s in day['settings']]
        pb = create_plugboard(day['plugboard'])

        for pt, ct in day['messages']:
            positions = get_positions(notches, settings, 6)
            for i, pos in enumerate(positions):
                c = encrypt_char_with_order(idx(pt[i]),
                                           [r1, r2, r3], [ri1, ri2, ri3],
                                           pos, Ref, pb)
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
    for i, pos in enumerate(positions):
        c = encrypt_char_with_order(idx(sample_pt[i]),
                                   [RX, RY, RZ], [rx_inv, ry_inv, rz_inv],
                                   pos, Ref, sample_pb)
        if c == idx(sample_ct[i]):
            matches += 1
    return matches

max_total = 35 + total_msgs * 6
print(f"Maximum score: {max_total}")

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
        Ref = random_reflector_2fixed(f1, f2)

        score = full_score(RX, RY, RZ, Ref, x_notch, y_notch)

        no_improve = 0
        while no_improve < 3000:
            choice = random.random()

            if choice < 0.35:
                new_RX = mutate_perm(RX)
                new_score = full_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                new_score = full_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_score = full_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.90:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_score = full_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            else:
                new_xn = random.randint(0, N-1)
                new_yn = random.randint(0, N-1)
                new_score = full_score(RX, RY, RZ, Ref, new_xn, new_yn)
                if new_score >= score:
                    x_notch, y_notch = new_xn, new_yn
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1

            if score == max_total:
                sample_s = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
                return (score, sample_s, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

        if score > best_score:
            best_score = score
            sample_s = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
            best_config = (score, sample_s, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

    return best_config

def main():
    print("=== Full Log + Sample Scoring ===", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers", flush=True)

    start = time.time()
    best_total = 0
    best_sample = 0
    best_result = None

    batch = 0
    while time.time() - start < 600:
        tasks = [(int(time.time() * 1000000) + i + batch * 10000, 60) for i in range(ncpu)]

        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)

        for result in results:
            if result:
                total_s, sample_s = result[0], result[1]
                if total_s > best_total:
                    best_total = total_s
                    best_sample = sample_s
                    best_result = result
                    x_n, y_n = result[6], result[7]
                    f1, f2 = result[8], result[9]
                    print(f"Batch {batch}: total={total_s}/{max_total}, sample={sample_s}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

                    if sample_s == 35:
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
            print(f"Batch {batch}: best total={best_total}/{max_total}, sample={best_sample}/35 ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        RX, RY, RZ, Ref = best_result[2], best_result[3], best_result[4], best_result[5]
        x_n, y_n = best_result[6], best_result[7]
        rx_str = ''.join(chr_idx(r) for r in RX)
        ry_str = ''.join(chr_idx(r) for r in RY)
        rz_str = ''.join(chr_idx(r) for r in RZ)
        print(f"Best: total={best_total}/{max_total}, sample={best_sample}/35")
        print(f"RX: {rx_str}")
        print(f"RY: {ry_str}")
        print(f"RZ: {rz_str}")

if __name__ == "__main__":
    main()
