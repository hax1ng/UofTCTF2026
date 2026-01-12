#!/usr/bin/env python3
"""
Exploit the equality constraint from self-encryption.

Key insight: With 3 self-encryptions and 2 fixed points, by pigeonhole
at least 2 positions hit the SAME fixed point. This means the rotor
outputs at those positions are EQUAL.

For positions i and j with inputs L_i and L_j, if both hit f1:
  RZ(RY(RX(L_i))) at pos_i = f1
  RZ(RY(RX(L_j))) at pos_j = f1

This is a strong constraint on the rotor permutations!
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

# Self-encryption: positions 3, 19, 27 with inputs Q, B, E (after plugboard)
SELF_ENC = [(3, idx('Q')), (19, idx('B')), (27, idx('E'))]

# Parse log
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

def combined_score(RX, RY, RZ, Ref, x_notch, y_notch):
    """Score against sample + day 3 (both XYZ order)."""
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    notches = [x_notch, y_notch]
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

    # Day 3 (XYZ order)
    day3 = all_days[3]
    positions_list = [get_positions(notches, day3['settings'], 6)]
    for pt, ct in day3['messages']:
        positions = positions_list[0]
        for i, (p1, p2, p3) in enumerate(positions):
            c = day3['pb'][pt[i]]
            c = rotor_at_pos(RX, p1, c)
            c = rotor_at_pos(RY, p2, c)
            c = rotor_at_pos(RZ, p3, c)
            c = Ref[c]
            c = rotor_inv_at_pos(rz_inv, p3, c)
            c = rotor_inv_at_pos(ry_inv, p2, c)
            c = rotor_inv_at_pos(rx_inv, p1, c)
            c = day3['pb'][c]
            if c == ct[i]:
                matches += 1

    return matches

TOTAL = 35 + 600  # sample + day3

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

def get_rotor_output(RX, RY, RZ, x_notch, y_notch, pos_idx, letter):
    """Get rotor output at a position."""
    positions = get_positions([x_notch, y_notch], sample_settings, pos_idx + 1)
    p1, p2, p3 = positions[pos_idx]
    c = letter
    c = rotor_at_pos(RX, p1, c)
    c = rotor_at_pos(RY, p2, c)
    c = rotor_at_pos(RZ, p3, c)
    return c

def check_equality_case(RX, RY, RZ, x_notch, y_notch, f1, f2, case):
    """
    Check if rotors satisfy a specific equality case.
    case: tuple of 2 indices that share the same fixed point
    """
    outputs = []
    for pos_idx, letter in SELF_ENC:
        out = get_rotor_output(RX, RY, RZ, x_notch, y_notch, pos_idx, letter)
        outputs.append(out)

    # Check equality constraint
    i, j = case
    if outputs[i] != outputs[j]:
        return False

    # Check that all outputs are fixed points
    shared = outputs[i]
    if shared != f1 and shared != f2:
        return False

    k = 3 - i - j  # The third index
    if outputs[k] != f1 and outputs[k] != f2:
        return False

    return True

def search_worker(args):
    """Search with equality constraint."""
    f1, f2, x_notch, y_notch, case, seed, max_restarts = args
    random.seed(seed)

    best_score = 0
    best_config = None
    valid_found = 0

    for _ in range(max_restarts):
        # Generate random rotors
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)

        # Check equality case
        if not check_equality_case(RX, RY, RZ, x_notch, y_notch, f1, f2, case):
            continue

        valid_found += 1
        Ref = random_reflector_2fixed(f1, f2)
        score = combined_score(RX, RY, RZ, Ref, x_notch, y_notch)

        # Hill climb
        no_improve = 0
        while no_improve < 1000:
            choice = random.random()

            if choice < 0.35:
                new_RX = mutate_perm(RX)
                if check_equality_case(new_RX, RY, RZ, x_notch, y_notch, f1, f2, case):
                    new_score = combined_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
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
                if check_equality_case(RX, new_RY, RZ, x_notch, y_notch, f1, f2, case):
                    new_score = combined_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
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
                if check_equality_case(RX, RY, new_RZ, x_notch, y_notch, f1, f2, case):
                    new_score = combined_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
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
                new_score = combined_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1

            if score == TOTAL:
                return (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2, case, valid_found)

        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2, case, valid_found)

    if best_config:
        return best_config
    return (0, None, None, None, None, x_notch, y_notch, f1, f2, case, valid_found)

def full_log_score(RX, RY, RZ, Ref, notches):
    """Score against all log data."""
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
    print("=== Equality-Based Search ===", flush=True)
    print(f"Sample + Day3: {TOTAL} pairs\n", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)

    # Equality cases: which 2 of 3 positions share same fixed point
    equality_cases = [(0, 1), (0, 2), (1, 2)]

    start = time.time()
    best_score = 0
    best_result = None

    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)

    for fp_idx, (f1, f2) in enumerate(fixed_pairs):
        if time.time() - start > 900:
            break

        # Sample notch combinations
        notch_pairs = [(x, y) for x in range(N) for y in range(N)]
        random.shuffle(notch_pairs)
        notch_pairs = notch_pairs[:30]

        tasks = []
        for xn, yn in notch_pairs:
            for case in equality_cases:
                tasks.append((f1, f2, xn, yn, case, int(time.time()*1000000)+len(tasks), 50))

        with Pool(ncpu) as pool:
            results = pool.map(search_worker, tasks)

        for result in results:
            if result[1] is not None:
                score = result[0]
                if score > best_score:
                    best_score = score
                    best_result = result
                    x_n, y_n = result[5], result[6]
                    case = result[9]
                    print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)}) case={case}: "
                          f"{score}/{TOTAL} ({100*score/TOTAL:.1f}%)", flush=True)

                    if score == TOTAL or score >= 600:  # High threshold
                        RX, RY, RZ, Ref = result[1], result[2], result[3], result[4]

                        # Test against full log with various Z notches
                        print("Testing full log...")
                        for z_notch in range(N):
                            notches = {'X': x_n, 'Y': y_n, 'Z': z_notch}
                            log_score = full_log_score(RX, RY, RZ, Ref, notches)
                            if log_score > 5000:
                                print(f"Z@{chr_idx(z_notch)}: {log_score}/6000 ({100*log_score/6000:.1f}%)")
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

        if fp_idx % 10 == 0:
            print(f"Progress: {fp_idx}/325 fixed pairs, best={best_score}/{TOTAL} ({100*best_score/TOTAL:.1f}%) ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    print(f"Best: {best_score}/{TOTAL} ({100*best_score/TOTAL:.1f}%)")

if __name__ == "__main__":
    main()
