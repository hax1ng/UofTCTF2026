#!/usr/bin/env python3
"""
Diagnostic solver that allows reflector with fixed points.

Key insight: Sample has self-encryptions (Q→Q, P→P, E→E) at positions 3, 19, 27.
This is mathematically impossible with a no-fixed-point reflector.
So either the reflector HAS fixed points, or we're missing something.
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

# Identify self-encryptions
print("=== Self-encryption analysis ===")
for i in range(len(sample_pt)):
    if sample_pt[i] == sample_ct[i]:
        pt_char = sample_pt[i]
        pb_pt = chr_idx(pb[idx(pt_char)])
        print(f"Position {i}: {pt_char}→{pt_char}, pb[{pt_char}]={pb_pt}")
        print(f"  This means core encryption: {pb_pt}→{pb_pt}")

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
        # Check notch BEFORE stepping
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def encrypt_char(pt_idx, RX, RY, RZ, Ref, x_pos, y_pos, z_pos):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    c = pb[pt_idx]
    c = rotor_at_pos(RX, x_pos, c)
    c = rotor_at_pos(RY, y_pos, c)
    c = rotor_at_pos(RZ, z_pos, c)
    c = Ref[c]
    c = rotor_inv_at_pos(rz_inv, z_pos, c)
    c = rotor_inv_at_pos(ry_inv, y_pos, c)
    c = rotor_inv_at_pos(rx_inv, x_pos, c)
    c = pb[c]
    return c

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        result = encrypt_char(idx(sample_pt[i]), RX, RY, RZ, Ref, x_pos, y_pos, z_pos)
        if result == idx(sample_ct[i]):
            matches += 1
    return matches

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def random_reflector_with_fixed():
    """Generate reflector that may have fixed points."""
    # Start with identity
    ref = list(range(N))
    letters = list(range(N))
    random.shuffle(letters)

    # Decide how many pairs (11-13, allowing 0-4 fixed points)
    n_pairs = random.choice([11, 12, 13])

    # Create pairs
    for i in range(0, 2*n_pairs, 2):
        a, b = letters[i], letters[i+1]
        ref[a], ref[b] = b, a

    return ref

def random_involution():
    """Generate proper involution (all swaps, no fixed points)."""
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        ref[letters[i]], ref[letters[i+1]] = letters[i+1], letters[i]
    return ref

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_ref(ref):
    """Mutate reflector while maintaining involution property."""
    new = ref[:]
    # Find all pairs (including fixed points)
    pairs = [(i, new[i]) for i in range(N) if i <= new[i]]

    if len([p for p in pairs if p[0] != p[1]]) >= 2:
        # Swap two existing pairs
        real_pairs = [(a, b) for a, b in pairs if a != b]
        (a, b), (c, d) = random.sample(real_pairs, 2)
        # Reconnect: a-c, b-d
        new[a], new[c] = c, a
        new[b], new[d] = d, b
    return new

print("\n=== Starting search with flexible reflector ===\n")

best_score = 0
best_config = None
start = time.time()

while time.time() - start < 300:  # 5 minutes
    # Random starting point
    RX = random_perm()
    RY = random_perm()
    RZ = random_perm()
    Ref = random_involution()  # Start with proper involution

    x_notch = random.randint(0, N-1)
    y_notch = random.randint(0, N-1)

    score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

    # Hill climb
    no_improve = 0
    while no_improve < 3000:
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
            new_Ref = mutate_ref(Ref)
            new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
            if new_score >= score:
                Ref = new_Ref
                no_improve = 0 if new_score > score else no_improve + 1
                score = new_score
            else:
                no_improve += 1

        if score == 35:
            break

    if score > best_score:
        best_score = score
        best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch)
        print(f"New best: {score}/35 at X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)} ({time.time()-start:.1f}s)")

        # Check for fixed points in reflector
        fixed_pts = [i for i in range(N) if Ref[i] == i]
        if fixed_pts:
            print(f"  Reflector has {len(fixed_pts)} fixed points: {[chr_idx(f) for f in fixed_pts]}")

    if score == 35:
        break

print(f"\n=== Final result ===")
if best_config:
    RX, RY, RZ, Ref, x_n, y_n = best_config
    print(f"Best: {best_score}/35")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

    # Format reflector pairs
    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                   for i in range(N) if i < Ref[i]])
    fixed = [chr_idx(i) for i in range(N) if Ref[i] == i]
    print(f"Ref pairs: {pairs}")
    print(f"Fixed points: {fixed}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

    if best_score == 35:
        ref_str = '_'.join(''.join(p) for p in pairs)
        rx_str = ''.join(chr_idx(r) for r in RX)
        ry_str = ''.join(chr_idx(r) for r in RY)
        rz_str = ''.join(chr_idx(r) for r in RZ)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
