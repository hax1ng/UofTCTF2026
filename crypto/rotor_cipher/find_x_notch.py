#!/usr/bin/env python3
"""
Find X notch position from sample data.
Sample uses XYZ order with setting ['O', 'J', 'B'] and 35 characters.
X positions: P, Q, R, ..., N (positions 15 to 13 wrapping around).
"""

import string
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm): inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"
RZ = [idx(c) for c in RZ_str]

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

# Build mappings by X position
by_x_pos = defaultdict(dict)
x_start = idx('O')  # Starting position before first rotation

for i in range(len(sample_pt)):
    x_pos = (x_start + 1 + i) % N  # X position after rotation for char i
    pt_after_pb = pb[idx(sample_pt[i])]
    ct_after_pb = pb[idx(sample_ct[i])]
    by_x_pos[x_pos][pt_after_pb] = ct_after_pb

# Complete by symmetry
for x_pos in by_x_pos:
    partial = by_x_pos[x_pos]
    to_add = {v: k for k, v in partial.items() if v not in partial}
    partial.update(to_add)

print("X positions in sample:")
for x_pos in sorted(by_x_pos.keys()):
    print(f"  {chr_idx(x_pos)}: {len(by_x_pos[x_pos])} mappings")

complete_positions = [p for p in sorted(by_x_pos.keys()) if len(by_x_pos[p]) == 26]
print(f"\nComplete positions: {[chr_idx(p) for p in complete_positions]}")

# For each RX candidate, compute Inner and check consistency
# Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y should be same for all X positions
# M = X^(-1) @ Inner @ X
# So X @ M @ X^(-1) = Inner (constant)

# For different X positions with same (Y, Z) positions, Inner should be same
# If X's notch causes Y to step, Inner will change

# We need to find an RX such that X @ M @ X^(-1) is consistent
# across all X positions that DON'T cross the notch

# For now, let's check pairwise consistency to find where the break is
print("\n=== Testing pairwise consistency ===")
print("If X has a notch, there should be a break point where Inner changes.")

# Since we don't know RX, we can't compute Inner directly
# But we can check if permutations at different X positions give consistent constraints

# Alternative: use the fact that Y and Z positions are fixed (J, B)
# The full permutation M depends on X position
# M at X=x1 vs M at X=x2 should be related by X conjugation IF no notch crossing

# Let's look for patterns in the raw mappings
print("\nLooking for mapping changes that might indicate notch crossing...")

# For each consecutive pair of X positions
x_positions = sorted([p for p in by_x_pos.keys()])
for i in range(len(x_positions) - 1):
    x1, x2 = x_positions[i], x_positions[(i+1) % len(x_positions)]
    if len(by_x_pos[x1]) < 26 or len(by_x_pos[x2]) < 26:
        continue

    perm1 = [by_x_pos[x1][k] for k in range(N)]
    perm2 = [by_x_pos[x2][k] for k in range(N)]

    # These are the full cipher permutations at different X positions
    # They should be related if no notch crossing

    # Check fixed points (chars that map to themselves)
    fixed1 = sum(1 for k in range(N) if perm1[k] == k)
    fixed2 = sum(1 for k in range(N) if perm2[k] == k)

    # Check cycles
    cycles1 = []
    visited = set()
    for start in range(N):
        if start in visited:
            continue
        cycle = []
        cur = start
        while cur not in visited:
            visited.add(cur)
            cycle.append(cur)
            cur = perm1[cur]
        cycles1.append(len(cycle))

    print(f"{chr_idx(x1)} -> {chr_idx(x2)}: fixed1={fixed1}, fixed2={fixed2}")

# Actually, since all sample data is XYZ with Y@J and Z@B fixed,
# the Inner permutation should be the same for all X positions (if no notch)
# The observed permutation M = X^(-1) @ Inner @ X

# If we had two consecutive X positions without notch crossing:
# M1 = X(x1)^(-1) @ Inner @ X(x1)
# M2 = X(x2)^(-1) @ Inner @ X(x2)

# Then X(x1) @ M1 @ X(x1)^(-1) = X(x2) @ M2 @ X(x2)^(-1) = Inner

# Let's try to find a pattern: compute the "composition" M2 @ M1^(-1)
# If there's a notch at some position, the composition should change structure

print("\n=== Checking cycle structure changes ===")
for i in range(len(complete_positions) - 1):
    x1, x2 = complete_positions[i], complete_positions[i+1]
    perm1 = [by_x_pos[x1][k] for k in range(N)]
    perm2 = [by_x_pos[x2][k] for k in range(N)]
    perm1_inv = compute_inverse(perm1)

    # M2 @ M1^(-1)
    comp = compose(perm2, perm1_inv)

    # This composition should have a specific structure if related by X conjugation
    # If there's a notch crossing, the structure will be different

    # Check if composition is identity (unlikely) or has specific cycle structure
    is_id = all(comp[i] == i for i in range(N))
    cycles = []
    visited = set()
    for start in range(N):
        if start in visited:
            continue
        cycle = []
        cur = start
        while cur not in visited:
            visited.add(cur)
            cycle.append(cur)
            cur = comp[cur]
        if len(cycle) > 1:
            cycles.append(len(cycle))

    print(f"{chr_idx(x1)} -> {chr_idx(x2)}: identity={is_id}, cycles={sorted(cycles)}")
