#!/usr/bin/env python3
"""
Solver with reflector having exactly 2 fixed points (12 swap pairs).
"""

import random
import time
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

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
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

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

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def random_reflector_2fixed():
    """Generate reflector with exactly 2 fixed points."""
    letters = list(range(N))
    random.shuffle(letters)

    # First 2 letters are fixed points
    fixed = letters[:2]

    # Rest form 12 swap pairs
    to_swap = letters[2:]
    ref = list(range(N))
    for i in range(0, 24, 2):
        a, b = to_swap[i], to_swap[i+1]
        ref[a], ref[b] = b, a

    return ref

def mutate_ref_2fixed(ref):
    """Mutate reflector while maintaining exactly 2 fixed points."""
    fixed = [i for i in range(N) if ref[i] == i]
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]

    new = ref[:]
    choice = random.random()

    if choice < 0.3 and len(fixed) == 2 and len(pairs) >= 1:
        # Move a fixed point into a pair
        f = random.choice(fixed)
        (a, b) = random.choice(pairs)
        # f stays fixed, swap a with new fixed point, b with something else
        # Actually, let's keep it simpler: swap which letters are the 2 fixed points

        # Choose one pair to break and one fixed point to swap
        (p1, p2) = random.choice(pairs)
        new[p1] = p1  # p1 becomes fixed
        new[f] = p2  # f swaps with p2
        new[p2] = f

    elif len(pairs) >= 2:
        # Swap two pairs
        (a, b), (c, d) = random.sample(pairs, 2)
        new[a], new[c] = c, a
        new[b], new[d] = d, b

    return new

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

print("=== Solver with 2-fixed-point reflector ===\n")

best_score = 0
best_config = None
start = time.time()

while time.time() - start < 300:  # 5 minutes
    RX = random_perm()
    RY = random_perm()
    RZ = random_perm()
    Ref = random_reflector_2fixed()

    x_notch = random.randint(0, N-1)
    y_notch = random.randint(0, N-1)

    score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

    # Hill climb
    no_improve = 0
    while no_improve < 5000:
        choice = random.random()

        if choice < 0.25:
            new_RX = mutate_perm(RX)
            new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
            if new_score >= score:
                RX = new_RX
                no_improve = 0 if new_score > score else no_improve + 1
                score = new_score
            else:
                no_improve += 1
        elif choice < 0.5:
            new_RY = mutate_perm(RY)
            new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
            if new_score >= score:
                RY = new_RY
                no_improve = 0 if new_score > score else no_improve + 1
                score = new_score
            else:
                no_improve += 1
        elif choice < 0.75:
            new_RZ = mutate_perm(RZ)
            new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
            if new_score >= score:
                RZ = new_RZ
                no_improve = 0 if new_score > score else no_improve + 1
                score = new_score
            else:
                no_improve += 1
        else:
            new_Ref = mutate_ref_2fixed(Ref)
            # Verify still has 2 fixed points
            fixed = sum(1 for i in range(N) if new_Ref[i] == i)
            if fixed == 2:
                new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            else:
                no_improve += 1

        if score == 35:
            break

    if score > best_score:
        best_score = score
        best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch)
        fixed_pts = [chr_idx(i) for i in range(N) if Ref[i] == i]
        print(f"New best: {score}/35 at X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}, fixed={fixed_pts} ({time.time()-start:.1f}s)")

    if score == 35:
        break

print(f"\n=== Final result ===")
if best_config:
    RX, RY, RZ, Ref, x_n, y_n = best_config
    print(f"Best: {best_score}/35")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                   for i in range(N) if i < Ref[i]])
    fixed = [chr_idx(i) for i in range(N) if Ref[i] == i]
    print(f"Ref pairs (12): {pairs}")
    print(f"Fixed points (2): {fixed}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

    if best_score == 35:
        ref_str = '_'.join(''.join(p) for p in pairs)
        rx_str = ''.join(chr_idx(r) for r in RX)
        ry_str = ''.join(chr_idx(r) for r in RY)
        rz_str = ''.join(chr_idx(r) for r in RZ)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
