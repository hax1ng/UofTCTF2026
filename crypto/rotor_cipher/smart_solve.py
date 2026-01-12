#!/usr/bin/env python3
"""
Smart solver: use sampled log data from ALL orderings for optimization.
"""

import random
import math
import time
import re
from itertools import combinations
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Parse all days
def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()
    days = []
    current_day = None
    for line in lines:
        line = line.strip()
        day_match = re.match(r"(\d+): rotor: \[(.+?)\], plugboard: \[(.+?)\] setting: \[(.+?)\]", line)
        if day_match:
            if current_day is not None:
                days.append(current_day)
            day_num = int(day_match.group(1))
            rotor_str = day_match.group(2)
            rotor_order = [s.strip().strip("'") for s in rotor_str.split(',')]
            pb_str = day_match.group(3)
            pb_pairs = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            pb = list(range(N))
            for a, b in pb_pairs:
                pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
            set_str = day_match.group(4)
            settings = [idx(s.strip().strip("'")) for s in set_str.split(',')]
            current_day = {'day': day_num, 'order': rotor_order, 'pb': pb, 'settings': settings, 'messages': []}
            continue
        msg_match = re.match(r"(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
        if msg_match and current_day is not None:
            pt = [idx(c) for c in msg_match.group(2)]
            ct = [idx(c) for c in msg_match.group(3)]
            current_day['messages'].append((pt, ct))
    if current_day is not None:
        days.append(current_day)
    return days

all_days = parse_log()

# Sample data
sample_pt = [idx(c) for c in "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"]
sample_ct = [idx(c) for c in "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"]
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

# Create sampled eval set: sample + 10 messages from each day
MSGS_PER_DAY = 10
eval_days = []
for day in all_days:
    sampled = random.sample(day['messages'], min(MSGS_PER_DAY, len(day['messages'])))
    eval_days.append({
        'order': day['order'],
        'pb': day['pb'],
        'settings': day['settings'],
        'messages': sampled
    })

TOTAL = 35 + sum(len(d['messages']) * 6 for d in eval_days)
print(f"Eval set: sample (35) + {sum(len(d['messages']) for d in eval_days)} sampled messages = {TOTAL} pairs")

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_positions_for_order(order, settings, notches, length):
    positions = []
    pos = list(settings)
    first_notch = notches.get(order[0], -1)
    second_notch = notches.get(order[1], -1)
    for _ in range(length):
        was_first = (pos[0] == first_notch)
        pos[0] = (pos[0] + 1) % N
        if was_first:
            was_second = (pos[1] == second_notch)
            pos[1] = (pos[1] + 1) % N
            if was_second:
                pos[2] = (pos[2] + 1) % N
        positions.append(tuple(pos))
    return positions

def eval_score(RX, RY, RZ, Ref, notches):
    """Score against eval set."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {'X': inverse(RX), 'Y': inverse(RY), 'Z': inverse(RZ)}
    matches = 0

    # Sample (XYZ order)
    positions = get_positions_for_order(['X', 'Y', 'Z'], sample_settings, notches, 35)
    for i, pos in enumerate(positions):
        c = sample_pb[sample_pt[i]]
        for j, r in enumerate(['X', 'Y', 'Z']):
            c = rotor_at_pos(rotors[r], pos[j], c)
        c = Ref[c]
        for j in range(2, -1, -1):
            r = ['X', 'Y', 'Z'][j]
            c = rotor_inv_at_pos(rotor_invs[r], pos[j], c)
        c = sample_pb[c]
        if c == sample_ct[i]:
            matches += 1

    # Sampled log data
    for day in eval_days:
        order = day['order']
        pb = day['pb']
        settings = day['settings']
        for pt, ct in day['messages']:
            positions = get_positions_for_order(order, settings, notches, 6)
            for i, pos in enumerate(positions):
                c = pb[pt[i]]
                for j, r in enumerate(order):
                    c = rotor_at_pos(rotors[r], pos[j], c)
                c = Ref[c]
                for j in range(2, -1, -1):
                    r = order[j]
                    c = rotor_inv_at_pos(rotor_invs[r], pos[j], c)
                c = pb[c]
                if c == ct[i]:
                    matches += 1

    return matches

def full_score(RX, RY, RZ, Ref, notches):
    """Score against ALL log data."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {'X': inverse(RX), 'Y': inverse(RY), 'Z': inverse(RZ)}
    total = 0

    for day in all_days:
        order = day['order']
        pb = day['pb']
        settings = day['settings']
        for pt, ct in day['messages']:
            positions = get_positions_for_order(order, settings, notches, 6)
            for i, pos in enumerate(positions):
                c = pb[pt[i]]
                for j, r in enumerate(order):
                    c = rotor_at_pos(rotors[r], pos[j], c)
                c = Ref[c]
                for j in range(2, -1, -1):
                    r = order[j]
                    c = rotor_inv_at_pos(rotor_invs[r], pos[j], c)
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
    seed, max_time, f1, f2 = args
    random.seed(seed)

    best_score = 0
    best_config = None
    start = time.time()

    while time.time() - start < max_time:
        # Random notches
        notches = {
            'X': random.randint(0, N-1),
            'Y': random.randint(0, N-1),
            'Z': random.randint(0, N-1)
        }

        # Random rotors
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        Ref = random_reflector_2fixed(f1, f2)

        score = eval_score(RX, RY, RZ, Ref, notches)

        # Simulated annealing
        T = 30.0
        T_min = 0.1
        alpha = 0.998
        iterations = 0

        while T > T_min and iterations < 10000:
            iterations += 1
            choice = random.random()
            strength = 2 if T > 10 else 1

            if choice < 0.25:
                new_RX = mutate_perm(RX, strength)
                new_score = eval_score(new_RX, RY, RZ, Ref, notches)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    RX = new_RX
                    score = new_score
            elif choice < 0.50:
                new_RY = mutate_perm(RY, strength)
                new_score = eval_score(RX, new_RY, RZ, Ref, notches)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    RY = new_RY
                    score = new_score
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ, strength)
                new_score = eval_score(RX, RY, new_RZ, Ref, notches)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    RZ = new_RZ
                    score = new_score
            elif choice < 0.90:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2, strength)
                new_score = eval_score(RX, RY, RZ, new_Ref, notches)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    Ref = new_Ref
                    score = new_score
            else:
                # Mutate one notch
                new_notches = notches.copy()
                r = random.choice(['X', 'Y', 'Z'])
                new_notches[r] = random.randint(0, N-1)
                new_score = eval_score(RX, RY, RZ, Ref, new_notches)
                delta = new_score - score
                if delta > 0 or random.random() < math.exp(delta / T):
                    notches = new_notches
                    score = new_score

            T *= alpha

            if score > best_score:
                best_score = score
                best_config = (score, RX[:], RY[:], RZ[:], Ref[:], notches.copy(), f1, f2)

                if score == TOTAL:
                    return best_config

    return best_config

def main():
    print(f"=== Smart Solver ===\n")

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)

    start = time.time()
    best_score = 0
    best_result = None

    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)

    for batch, (f1, f2) in enumerate(fixed_pairs):
        if time.time() - start > 900:
            break

        tasks = [(int(time.time() * 1000000) + i, 60, f1, f2) for i in range(ncpu)]

        with Pool(ncpu) as pool:
            results = pool.map(sa_worker, tasks)

        for result in results:
            if result and result[0] > best_score:
                best_score = result[0]
                best_result = result
                pct = 100 * best_score / TOTAL
                notches = result[5]
                print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(notches['X'])},{chr_idx(notches['Y'])},{chr_idx(notches['Z'])}): "
                      f"{best_score}/{TOTAL} ({pct:.1f}%)", flush=True)

                # If we hit > 90%, verify against full log
                if pct > 90:
                    RX, RY, RZ, Ref = result[1], result[2], result[3], result[4]
                    log_score = full_score(RX, RY, RZ, Ref, notches)
                    print(f"  Full log: {log_score}/6000 ({100*log_score/6000:.1f}%)")

                    if log_score > 5500:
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

        if batch % 5 == 0:
            print(f"Batch {batch}: best {best_score}/{TOTAL} ({100*best_score/TOTAL:.1f}%) ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        print(f"Best: {best_score}/{TOTAL} ({100*best_score/TOTAL:.1f}%)")

if __name__ == "__main__":
    main()
