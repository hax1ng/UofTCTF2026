#!/usr/bin/env python3
"""
Constraint-based solver exploiting self-encryption equations.

Key insight: Self-encryption at positions 3, 19, 27 means rotor output = fixed point.
With 2 fixed points and 3 positions, by pigeonhole at least 2 must hit same fixed point.
This creates equality constraints we can exploit.
"""

import random
import time
import re
from itertools import combinations, permutations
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
sample_settings = [idx('O'), idx('J'), idx('B')]  # X@O, Y@J, Z@B

# Self-encryption positions and the input letter (AFTER plugboard)
# Pos 3: Q -> Q, pb[Q] = Q
# Pos 19: P -> P, pb[P] = B
# Pos 27: E -> E, pb[E] = E
SELF_ENC_POSITIONS = [3, 19, 27]
SELF_ENC_INPUTS = [idx('Q'), idx('B'), idx('E')]  # After plugboard

def get_positions(notches, starts, length):
    """Get rotor positions for XYZ order."""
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

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_self_enc_positions(x_notch, y_notch):
    """Get rotor positions at self-encryption indices."""
    positions = get_positions([x_notch, y_notch], sample_settings, 28)
    return [positions[i] for i in SELF_ENC_POSITIONS]

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    matches = 0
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

def check_self_enc(RX, RY, RZ, x_notch, y_notch, f1, f2):
    """Check if rotors satisfy self-encryption constraint."""
    se_positions = get_self_enc_positions(x_notch, y_notch)
    outputs = []
    for i, (p1, p2, p3) in enumerate(se_positions):
        c = SELF_ENC_INPUTS[i]
        c = rotor_at_pos(RX, p1, c)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        outputs.append(c)

    # Check if all outputs are fixed points
    for out in outputs:
        if out != f1 and out != f2:
            return False, outputs
    return True, outputs

def search_with_constraints(args):
    """Search with self-encryption constraint enforced."""
    f1, f2, x_notch, y_notch, seed, max_iters = args
    random.seed(seed)

    best_score = 0
    best_config = None
    attempts = 0
    valid_configs = 0

    for _ in range(max_iters):
        attempts += 1

        # Generate random rotors
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)

        # Check self-encryption constraint
        valid, outputs = check_self_enc(RX, RY, RZ, x_notch, y_notch, f1, f2)
        if not valid:
            continue

        valid_configs += 1
        Ref = random_reflector_2fixed(f1, f2)

        # Hill climb
        score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
        no_improve = 0

        while no_improve < 500:
            choice = random.random()

            if choice < 0.35:
                new_RX = mutate_perm(RX)
                v, _ = check_self_enc(new_RX, RY, RZ, x_notch, y_notch, f1, f2)
                if v:
                    new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RX = new_RX
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                v, _ = check_self_enc(RX, new_RY, RZ, x_notch, y_notch, f1, f2)
                if v:
                    new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RY = new_RY
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                v, _ = check_self_enc(RX, RY, new_RZ, x_notch, y_notch, f1, f2)
                if v:
                    new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RZ = new_RZ
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1

            if score == 35:
                return (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2, valid_configs)

        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2, valid_configs)

    if best_config:
        return best_config
    return (0, None, None, None, None, x_notch, y_notch, f1, f2, valid_configs)

# Parse log for verification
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

def full_score(RX, RY, RZ, Ref, notches):
    """Score against all log data."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {'X': inverse(RX), 'Y': inverse(RY), 'Z': inverse(RZ)}

    def get_positions_for_order(order, settings, length):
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

    total = 0
    for day in all_days:
        order = day['order']
        pb = day['pb']
        settings = day['settings']
        for pt, ct in day['messages']:
            positions = get_positions_for_order(order, settings, 6)
            for i, pos in enumerate(positions):
                c = pb[pt[i]]
                c = rotor_at_pos(rotors[order[0]], pos[0], c)
                c = rotor_at_pos(rotors[order[1]], pos[1], c)
                c = rotor_at_pos(rotors[order[2]], pos[2], c)
                c = Ref[c]
                c = rotor_inv_at_pos(rotor_invs[order[2]], pos[2], c)
                c = rotor_inv_at_pos(rotor_invs[order[1]], pos[1], c)
                c = rotor_inv_at_pos(rotor_invs[order[0]], pos[0], c)
                c = pb[c]
                if c == ct[i]:
                    total += 1
    return total

def main():
    print("=== Constraint-Based Solver ===", flush=True)
    print("Enforcing self-encryption constraint\n", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)

    start = time.time()
    best_score = 0
    best_result = None

    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)

    for fp_idx, (f1, f2) in enumerate(fixed_pairs):
        if time.time() - start > 600:
            break

        # Sample notch combinations
        notch_pairs = [(x, y) for x in range(N) for y in range(N)]
        random.shuffle(notch_pairs)
        notch_pairs = notch_pairs[:50]

        tasks = [(f1, f2, xn, yn, int(time.time()*1000000)+i, 100)
                 for i, (xn, yn) in enumerate(notch_pairs)]

        with Pool(ncpu) as pool:
            results = pool.map(search_with_constraints, tasks)

        for result in results:
            if result[1] is not None:
                score = result[0]
                if score > best_score:
                    best_score = score
                    best_result = result
                    x_n, y_n = result[5], result[6]
                    print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)}): "
                          f"{score}/35 (valid: {result[9]})", flush=True)

                    if score == 35:
                        RX, RY, RZ, Ref = result[1], result[2], result[3], result[4]

                        # Verify against log data
                        notches = {'X': x_n, 'Y': y_n, 'Z': -1}
                        log_score = full_score(RX, RY, RZ, Ref, notches)
                        print(f"\nLog score: {log_score}/6000 ({100*log_score/6000:.1f}%)")

                        if log_score > 5000:  # High confidence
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

        if fp_idx % 10 == 0:
            print(f"Progress: {fp_idx}/325 fixed pairs, best={best_score}/35 ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    print(f"Best: {best_score}/35")

if __name__ == "__main__":
    main()
