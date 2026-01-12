#!/usr/bin/env python3
"""
Use ALL log data (6000 pairs) as the scoring function.
The true solution must score 6000/6000 on the log.
"""

import random
import time
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Parse the log file to extract all pt/ct pairs with their positions
def parse_log():
    """Parse log to get (day, msg_idx, char_idx, pt, ct) tuples."""
    pairs = []
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()

    days = content.strip().split('\n\n')
    for day_idx, day_block in enumerate(days):
        lines = day_block.strip().split('\n')
        # Skip "Day X:" header
        for line in lines[1:]:
            if not line.strip():
                continue
            parts = line.split(' -> ')
            if len(parts) == 2:
                pt = parts[0].strip()
                ct = parts[1].strip()
                if len(pt) == 6 and len(ct) == 6:
                    pairs.append((day_idx, pt, ct))
    return pairs

log_pairs = parse_log()
print(f"Loaded {len(log_pairs)} log messages ({len(log_pairs) * 6} char pairs)")

# Sample data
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

def log_score(RX, RY, RZ, Ref, x_notch, y_notch):
    """Score against all log data."""
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    # Each day starts at (O, J, B) for rotors
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')

    total_matches = 0
    for day_idx, pt, ct in log_pairs:
        # Each day resets to starting position
        # But messages continue sequentially within a day
        # Actually, looking at the log format, each message is separate
        # The rotor position advances through the message

        # For simplicity, let's assume each message starts fresh from (O, J, B)
        # (This matches typical Enigma operation where you reset per message)
        positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 6)

        for i, (x_pos, y_pos, z_pos) in enumerate(positions):
            c = pb[idx(pt[i])]
            c = rotor_at_pos(RX, x_pos, c)
            c = rotor_at_pos(RY, y_pos, c)
            c = rotor_at_pos(RZ, z_pos, c)
            c = Ref[c]
            c = rotor_inv_at_pos(rz_inv, z_pos, c)
            c = rotor_inv_at_pos(ry_inv, y_pos, c)
            c = rotor_inv_at_pos(rx_inv, x_pos, c)
            c = pb[c]
            if c == idx(ct[i]):
                total_matches += 1

    return total_matches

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
        Ref = random_reflector_2fixed(f1, f2)

        log_s = log_score(RX, RY, RZ, Ref, x_notch, y_notch)

        no_improve = 0
        while no_improve < 5000:
            choice = random.random()

            if choice < 0.35:
                new_RX = mutate_perm(RX)
                new_log = log_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                if new_log >= log_s:
                    RX = new_RX
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                new_log = log_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                if new_log >= log_s:
                    RY = new_RY
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_log = log_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                if new_log >= log_s:
                    RZ = new_RZ
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            elif choice < 0.90:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_log = log_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_log >= log_s:
                    Ref = new_Ref
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1
            else:
                new_xn = random.randint(0, N-1)
                new_yn = random.randint(0, N-1)
                new_log = log_score(RX, RY, RZ, Ref, new_xn, new_yn)
                if new_log >= log_s:
                    x_notch, y_notch = new_xn, new_yn
                    no_improve = 0 if new_log > log_s else no_improve + 1
                    log_s = new_log
                else:
                    no_improve += 1

            if log_s == 6000:
                sample_s = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
                return (log_s, sample_s, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

        sample_s = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
        if log_s > best_log or (log_s == best_log and sample_s > best_sample):
            best_log = log_s
            best_sample = sample_s
            best_config = (log_s, sample_s, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)

    return best_config

def main():
    print("=== Full Log Scoring Search ===", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers", flush=True)

    start = time.time()
    best_log = 0
    best_sample = 0
    best_result = None

    batch = 0
    while time.time() - start < 600:  # 10 minutes
        tasks = [(int(time.time() * 1000000) + i + batch * 10000, 60) for i in range(ncpu)]

        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)

        for result in results:
            if result:
                log_s, sample_s = result[0], result[1]
                if log_s > best_log or (log_s == best_log and sample_s > best_sample):
                    best_log = log_s
                    best_sample = sample_s
                    best_result = result
                    x_n, y_n = result[6], result[7]
                    f1, f2 = result[8], result[9]
                    print(f"Batch {batch}: log={log_s}/6000, sample={sample_s}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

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
            print(f"Batch {batch}: best log={best_log}/6000, sample={best_sample}/35 ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final: log={best_log}/6000, sample={best_sample}/35 ({time.time()-start:.1f}s) ===", flush=True)

if __name__ == "__main__":
    main()
