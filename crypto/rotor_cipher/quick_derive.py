#!/usr/bin/env python3
"""
Quick test of derive approach with limited notch positions.
"""

import random
import time

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

pb_inv = inverse(pb)
sample_pairs = [(pb[idx(sample_pt[i])], pb_inv[idx(sample_ct[i])]) for i in range(len(sample_pt))]

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

# From group consistency
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

def get_positions(x_notch, y_notch):
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])
    positions = []
    for i in range(len(sample_pt)):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def score_rx(RX, x_notch, y_notch):
    positions = get_positions(x_notch, y_notch)
    ref_pairs = {}
    errors = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        a, b = sample_pairs[i]
        X_perm = rotor_perm(RX, x_pos)
        Y_perm = rotor_perm(RY, y_pos)
        Z_perm = rotor_perm(RZ, z_pos)
        t_a = Z_perm[Y_perm[X_perm[a]]]
        t_b = Z_perm[Y_perm[X_perm[b]]]
        if t_a == t_b:
            errors += 10
            continue
        if t_a in ref_pairs:
            if ref_pairs[t_a] != t_b:
                errors += 1
        else:
            ref_pairs[t_a] = t_b
        if t_b in ref_pairs:
            if ref_pairs[t_b] != t_a:
                errors += 1
        else:
            ref_pairs[t_b] = t_a
    return errors

def verify_sample(RX, RY, RZ, Ref, x_notch, y_notch):
    positions = get_positions(x_notch, y_notch)
    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(sample_pt[i])]
        X_fwd = rotor_perm(RX, x_pos)
        Y_fwd = rotor_perm(RY, y_pos)
        Z_fwd = rotor_perm(RZ, z_pos)
        c = Z_fwd[Y_fwd[X_fwd[c]]]
        c = Ref[c]
        X_inv = inverse(X_fwd)
        Y_inv = inverse(Y_fwd)
        Z_inv = inverse(Z_fwd)
        c = X_inv[Y_inv[Z_inv[c]]]
        c = pb[c]
        if c == idx(sample_ct[i]):
            matches += 1
    return matches

def derive_ref(RX, x_notch, y_notch):
    positions = get_positions(x_notch, y_notch)
    ref = list(range(N))
    pairs = {}
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        a, b = sample_pairs[i]
        X_perm = rotor_perm(RX, x_pos)
        Y_perm = rotor_perm(RY, y_pos)
        Z_perm = rotor_perm(RZ, z_pos)
        t_a = Z_perm[Y_perm[X_perm[a]]]
        t_b = Z_perm[Y_perm[X_perm[b]]]
        if t_a != t_b:
            ref[t_a] = t_b
            ref[t_b] = t_a
            pairs[(min(t_a, t_b), max(t_a, t_b))] = True
    # Fill remaining
    uncovered = [i for i in range(N) if ref[i] == i]
    for i in range(0, len(uncovered)-1, 2):
        ref[uncovered[i]] = uncovered[i+1]
        ref[uncovered[i+1]] = uncovered[i]
    return ref, pairs

print("=== Quick RX Derivation Test ===")
print(f"Testing with assumed RY and RZ from group consistency")
print()

# Test promising notch positions
# X starts at O (14), sample has 35 chars, so X positions cover 15 to 23 (wrap)
# If X notch is at O (14), Y steps before first char
# If X notch is at N (13), Y steps before char 25
# etc.

best_overall = (0, None, None, None, None)

for x_notch in range(N):
    for y_notch in range(N):
        best_score = float('inf')
        best_RX = None

        for trial in range(100):
            RX = list(range(N))
            random.shuffle(RX)
            score = score_rx(RX, x_notch, y_notch)

            for _ in range(50):
                i, j = random.sample(range(N), 2)
                RX[i], RX[j] = RX[j], RX[i]
                new_score = score_rx(RX, x_notch, y_notch)
                if new_score <= score:
                    score = new_score
                else:
                    RX[i], RX[j] = RX[j], RX[i]
                if score == 0:
                    break

            if score < best_score:
                best_score = score
                best_RX = RX[:]
            if score == 0:
                break

        if best_score == 0 and best_RX:
            Ref, pairs = derive_ref(best_RX, x_notch, y_notch)
            matches = verify_sample(best_RX, RY, RZ, Ref, x_notch, y_notch)
            if matches > best_overall[0]:
                best_overall = (matches, best_RX[:], Ref[:], x_notch, y_notch)
                print(f"X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}: score 0, {matches}/35 matches, {len(pairs)} pairs")
            if matches == 35:
                print("*** FOUND! ***")
                break
    if best_overall[0] == 35:
        break

print(f"\nBest: {best_overall[0]}/35")
if best_overall[1]:
    matches, RX, Ref, x_n, y_n = best_overall
    print(f"RX = {''.join(chr_idx(r) for r in RX)}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")
