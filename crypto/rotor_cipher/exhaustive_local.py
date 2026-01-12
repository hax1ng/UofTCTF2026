#!/usr/bin/env python3
"""
Exhaustive local search from the best 31/35 solution.
Try all single-swap modifications to break through.
"""

import itertools
import time
from multiprocessing import Pool, cpu_count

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
        x_was = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was:
            y_was = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was:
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

# Best 31/35 solution
RX_str = "ASWDZIFCGXTEYHKJRULPQNBMVO"
RY_str = "KNIWLTBPRGFXAOMJQZCSDHUEYV"
RZ_str = "BMLFHRVDJWOTXGNUZCIEQYPKAS"
Ref_pairs = [('A', 'G'), ('B', 'H'), ('C', 'P'), ('D', 'J'), ('E', 'K'),
             ('F', 'N'), ('I', 'Q'), ('L', 'Y'), ('M', 'X'), ('R', 'S'),
             ('T', 'U'), ('V', 'Z')]

RX_base = [idx(c) for c in RX_str]
RY_base = [idx(c) for c in RY_str]
RZ_base = [idx(c) for c in RZ_str]

Ref_base = list(range(N))
for a, b in Ref_pairs:
    Ref_base[idx(a)], Ref_base[idx(b)] = idx(b), idx(a)

x_notch = idx('F')
y_notch = idx('N')

print("=== Exhaustive Local Search ===", flush=True)
print(f"Starting from 31/35 solution", flush=True)

# Verify starting score
score = sample_score(RX_base, RY_base, RZ_base, Ref_base, x_notch, y_notch)
print(f"Verified starting score: {score}/35", flush=True)

best_score = score
best_config = None

# Try all single swaps in RX
print("\nTrying all single swaps in RX...", flush=True)
count = 0
for i, j in itertools.combinations(range(N), 2):
    RX = RX_base[:]
    RX[i], RX[j] = RX[j], RX[i]
    s = sample_score(RX, RY_base, RZ_base, Ref_base, x_notch, y_notch)
    if s > best_score:
        best_score = s
        best_config = ('RX', i, j, RX[:])
        print(f"  RX swap ({i},{j}): {s}/35", flush=True)
    count += 1
print(f"  Tested {count} swaps, best so far: {best_score}/35")

# Try all single swaps in RY
print("\nTrying all single swaps in RY...", flush=True)
for i, j in itertools.combinations(range(N), 2):
    RY = RY_base[:]
    RY[i], RY[j] = RY[j], RY[i]
    s = sample_score(RX_base, RY, RZ_base, Ref_base, x_notch, y_notch)
    if s > best_score:
        best_score = s
        best_config = ('RY', i, j, RY[:])
        print(f"  RY swap ({i},{j}): {s}/35", flush=True)
print(f"  Best so far: {best_score}/35")

# Try all single swaps in RZ
print("\nTrying all single swaps in RZ...", flush=True)
for i, j in itertools.combinations(range(N), 2):
    RZ = RZ_base[:]
    RZ[i], RZ[j] = RZ[j], RZ[i]
    s = sample_score(RX_base, RY_base, RZ, Ref_base, x_notch, y_notch)
    if s > best_score:
        best_score = s
        best_config = ('RZ', i, j, RZ[:])
        print(f"  RZ swap ({i},{j}): {s}/35", flush=True)
print(f"  Best so far: {best_score}/35")

# Try all reflector pair swaps (maintaining 2 fixed points)
print("\nTrying all reflector pair swaps...", flush=True)
pairs = [(i, Ref_base[i]) for i in range(N) if i < Ref_base[i]]
for (a, b), (c, d) in itertools.combinations(pairs, 2):
    Ref = Ref_base[:]
    Ref[a], Ref[c] = c, a
    Ref[b], Ref[d] = d, b
    s = sample_score(RX_base, RY_base, RZ_base, Ref, x_notch, y_notch)
    if s > best_score:
        best_score = s
        best_config = ('Ref', (a,b,c,d), Ref[:])
        print(f"  Ref swap ({chr_idx(a)}{chr_idx(b)},{chr_idx(c)}{chr_idx(d)}): {s}/35", flush=True)
print(f"  Best so far: {best_score}/35")

# Try all notch positions
print("\nTrying all notch combinations...", flush=True)
for xn in range(N):
    for yn in range(N):
        s = sample_score(RX_base, RY_base, RZ_base, Ref_base, xn, yn)
        if s > best_score:
            best_score = s
            best_config = ('notch', xn, yn)
            print(f"  Notch X@{chr_idx(xn)}, Y@{chr_idx(yn)}: {s}/35", flush=True)
print(f"  Best after notch search: {best_score}/35")

# Try double swaps (2 swaps in same rotor)
print("\nTrying double swaps in each rotor...", flush=True)
for rotor_name, base in [('RX', RX_base), ('RY', RY_base), ('RZ', RZ_base)]:
    count = 0
    for (i1, j1), (i2, j2) in itertools.combinations(itertools.combinations(range(N), 2), 2):
        if i1 == i2 or i1 == j2 or j1 == i2 or j1 == j2:
            continue  # Overlapping swaps
        R = base[:]
        R[i1], R[j1] = R[j1], R[i1]
        R[i2], R[j2] = R[j2], R[i2]
        if rotor_name == 'RX':
            s = sample_score(R, RY_base, RZ_base, Ref_base, x_notch, y_notch)
        elif rotor_name == 'RY':
            s = sample_score(RX_base, R, RZ_base, Ref_base, x_notch, y_notch)
        else:
            s = sample_score(RX_base, RY_base, R, Ref_base, x_notch, y_notch)
        if s > best_score:
            best_score = s
            print(f"  {rotor_name} double swap: {s}/35", flush=True)
            if rotor_name == 'RX':
                best_config = ('RX2', R[:])
            elif rotor_name == 'RY':
                best_config = ('RY2', R[:])
            else:
                best_config = ('RZ2', R[:])
        count += 1
        if count > 50000:  # Limit to avoid too long search
            break
    print(f"  {rotor_name}: tested {count} double swaps, best: {best_score}/35")

print(f"\n=== Final: {best_score}/35 ===", flush=True)
if best_config:
    print(f"Best improvement: {best_config[0]}")
