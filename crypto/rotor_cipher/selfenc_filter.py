#!/usr/bin/env python3
"""
Filter by self-encryption constraint, then search.
Self-encryption at positions 3, 19, 27 requires rotor output to hit fixed point.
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

# Self-encryption positions and the input letter (after plugboard)
# Pos 3: Q -> Q, pb[Q] = Q
# Pos 19: P -> P, pb[P] = B
# Pos 27: E -> E, pb[E] = E
SELF_ENC = [(3, idx('Q')), (19, idx('B')), (27, idx('E'))]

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

def get_rotor_output(RX, RY, RZ, x_notch, y_notch, pos_idx, letter):
    """Get the rotor output (before reflector) at a given position."""
    positions = get_positions([x_notch, y_notch], sample_settings, pos_idx + 1)
    x_pos, y_pos, z_pos = positions[pos_idx]
    c = letter
    c = rotor_at_pos(RX, x_pos, c)
    c = rotor_at_pos(RY, y_pos, c)
    c = rotor_at_pos(RZ, z_pos, c)
    return c

def check_self_enc(RX, RY, RZ, Ref, x_notch, y_notch, f1, f2):
    """Check if self-encryption constraint is satisfied."""
    for pos_idx, letter in SELF_ENC:
        out = get_rotor_output(RX, RY, RZ, x_notch, y_notch, pos_idx, letter)
        if out != f1 and out != f2:
            return False
    return True

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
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

def search_with_self_enc(args):
    """Search while maintaining self-encryption constraint."""
    f1, f2, x_notch, y_notch, seed, max_iters = args
    random.seed(seed)

    best_score = 0
    best_config = None
    valid_found = 0

    for restart in range(5):
        # Generate random initial state
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        Ref = random_reflector_2fixed(f1, f2)

        # Check if self-enc is satisfied
        if not check_self_enc(RX, RY, RZ, Ref, x_notch, y_notch, f1, f2):
            continue

        valid_found += 1
        score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

        # Hill climb while maintaining self-enc
        no_improve = 0
        while no_improve < max_iters:
            choice = random.random()

            if choice < 0.35:
                new_RX = mutate_perm(RX)
                if check_self_enc(new_RX, RY, RZ, Ref, x_notch, y_notch, f1, f2):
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
                if check_self_enc(RX, new_RY, RZ, Ref, x_notch, y_notch, f1, f2):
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
                if check_self_enc(RX, RY, new_RZ, Ref, x_notch, y_notch, f1, f2):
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
                # Reflector doesn't affect self-enc (only rotor outputs matter)
                new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1

            if score == 35:
                return (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2, valid_found)

        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2, valid_found)

    if best_config:
        return best_config
    return (0, None, None, None, None, x_notch, y_notch, f1, f2, valid_found)

def main():
    print("=== Self-Encryption Constraint Search ===", flush=True)

    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)

    start = time.time()
    best_score = 0
    best_result = None
    total_valid = 0

    # Generate all combinations
    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)

    for fp_idx, (f1, f2) in enumerate(fixed_pairs):
        if time.time() - start > 600:
            break

        # For each fixed point pair, try all notch combinations
        notch_pairs = [(x, y) for x in range(N) for y in range(N)]
        random.shuffle(notch_pairs)
        notch_pairs = notch_pairs[:100]  # Sample

        tasks = [(f1, f2, xn, yn, int(time.time()*1000000)+i, 3000)
                 for i, (xn, yn) in enumerate(notch_pairs)]

        with Pool(ncpu) as pool:
            results = pool.map(search_with_self_enc, tasks)

        for result in results:
            if result[1] is not None:  # Valid result found
                score = result[0]
                total_valid += result[9]
                if score > best_score:
                    best_score = score
                    best_result = result
                    x_n, y_n = result[5], result[6]
                    print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)}): "
                          f"{score}/35 (valid configs found: {result[9]})", flush=True)

                    if score == 35:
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

        if fp_idx % 20 == 0:
            print(f"Progress: {fp_idx}/325 fixed pairs, best={best_score}/35, valid_total={total_valid} ({time.time()-start:.1f}s)", flush=True)

    print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
    print(f"Best: {best_score}/35, total valid configs: {total_valid}")

if __name__ == "__main__":
    main()
