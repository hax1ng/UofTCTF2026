#!/usr/bin/env python3
"""
Try to derive RX from the sample data using known RY and RZ.

Sample uses XYZ order with:
- X position: cycles through P, Q, R, ... (position O + 1 + i for i-th char)
- Y position: J (fixed)
- Z position: B (fixed)

For XYZ at (x, J, B):
M = X(x)^(-1) @ Y(J)^(-1) @ Z(B)^(-1) @ Ref @ Z(B) @ Y(J) @ X(x)

Rearranging:
X(x) @ M @ X(x)^(-1) = Y(J)^(-1) @ Z(B)^(-1) @ Ref @ Z(B) @ Y(J) = T (constant!)

So for all sample positions, X(x) @ M @ X(x)^(-1) should equal the same T.
This gives us constraints on RX.
"""

import string
import re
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

RZ_str = "MSXHRLPOAEKTZFNWBCVIDUGQJY"
RZ = [idx(c) for c in RZ_str]

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

# Build plugboard
pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

# Get (plugboard-adjusted input, plugboard-adjusted output) pairs for each X position
sample_mappings = {}
for i in range(len(sample_pt)):
    x_pos = (idx('O') + 1 + i) % N
    pt_after_pb = pb[idx(sample_pt[i])]
    ct_after_pb = pb[idx(sample_ct[i])]
    if x_pos not in sample_mappings:
        sample_mappings[x_pos] = {}
    if pt_after_pb in sample_mappings[x_pos]:
        if sample_mappings[x_pos][pt_after_pb] != ct_after_pb:
            print(f"Conflict at x_pos {chr_idx(x_pos)}!")
    sample_mappings[x_pos][pt_after_pb] = ct_after_pb

print(f"X positions in sample: {sorted([chr_idx(p) for p in sample_mappings.keys()])}")
print(f"Mappings per position: {[len(v) for v in sample_mappings.values()]}")

# For this analysis, we don't need complete permutations
# We just need the raw mapping constraints

# If X(x) @ M @ X(x)^(-1) = T for all x, then:
# For mapping m -> c at position x:
# X(x)[M[X(x)^(-1)[i]]] = T[i] for all i
# i.e., X(x)[c] when X(x)[m] = input... hmm, let me think more carefully.

# At position x, if plaintext (after pb) is m and ciphertext is c, then M[m] = c
# The constraint is: X @ M @ X^(-1) = T
# i.e., for all i: X[M[X^(-1)[i]]] = T[i]
# Let j = X^(-1)[i], so X[j] = i
# Then X[M[j]] = T[X[j]]
# So for j in 0..25: X[M[j]] = T[X[j]]

# From sample at position x: we know M[m] = c for some (m, c) pairs
# Constraint: X[c] = T[X[m]]

# Since T is constant across all x, and X(x) varies with position:
# X(x1)[c1] = T[X(x1)[m1]] and X(x2)[c2] = T[X(x2)[m2]]

# X(x)[i] = (RX[(i + x) % N] - x) % N
# So X(x1)[c1] = (RX[(c1 + x1) % N] - x1) % N
# And X(x1)[m1] = (RX[(m1 + x1) % N] - x1) % N

# Let's denote RX[k] as r_k. Then:
# (r_{(c1+x1)%N} - x1) % N = T[(r_{(m1+x1)%N} - x1) % N]

# This is complex. Let me try a different approach.

# Since we know RY and RZ, let's compute T directly for a hypothetical RX
# and check if the sample constraints are satisfied.

def verify_rx_with_sample(RX):
    """Check if RX satisfies sample constraints."""
    # Compute T = Y(J)^(-1) @ Z(B)^(-1) @ Ref @ Z(B) @ Y(J)
    # But we don't know Ref yet!

    # Instead, check consistency: X(x1) @ M1 @ X(x1)^(-1) should equal X(x2) @ M2 @ X(x2)^(-1)
    # across different x positions

    computed_T = {}  # Position -> partial T mapping

    for x_pos, mappings in sample_mappings.items():
        X_perm = rotor_forward_perm(RX, x_pos)
        X_inv = compute_inverse(X_perm)

        # For each m -> c: X[c] = T[X[m]]
        for m, c in mappings.items():
            t_input = X_perm[m]
            t_output = X_perm[c]

            if t_input not in computed_T:
                computed_T[t_input] = t_output
            elif computed_T[t_input] != t_output:
                return False, computed_T

    return True, computed_T

# Try with a test RX
import random
test_RX = list(range(N))
random.shuffle(test_RX)

consistent, partial_T = verify_rx_with_sample(test_RX)
print(f"\nRandom RX consistent: {consistent}, T mappings: {len(partial_T)}")

# Now let's search for RX that gives consistent T

def count_inconsistencies(RX):
    """Count how many T inconsistencies for this RX."""
    computed_T = {}
    conflicts = 0

    for x_pos, mappings in sample_mappings.items():
        X_perm = rotor_forward_perm(RX, x_pos)

        for m, c in mappings.items():
            t_input = X_perm[m]
            t_output = X_perm[c]

            if t_input not in computed_T:
                computed_T[t_input] = t_output
            elif computed_T[t_input] != t_output:
                conflicts += 1

    return conflicts

import time

best_RX = list(range(N))
random.shuffle(best_RX)
best_conflicts = count_inconsistencies(best_RX)

print(f"\nSearching for RX...")
print(f"Initial: {best_conflicts} conflicts")

start = time.time()
restarts = 0
max_time = 120

while time.time() - start < max_time:
    restarts += 1

    RX = list(range(N))
    random.shuffle(RX)
    conflicts = count_inconsistencies(RX)

    no_improve = 0
    while no_improve < 5000:
        i, j = random.sample(range(N), 2)
        new_RX = RX[:]
        new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
        new_conflicts = count_inconsistencies(new_RX)

        if new_conflicts < conflicts:
            RX, conflicts = new_RX, new_conflicts
            no_improve = 0
        else:
            no_improve += 1

        if conflicts == 0:
            break

    if conflicts < best_conflicts:
        best_conflicts = conflicts
        best_RX = RX[:]
        print(f"Restart {restarts}: {best_conflicts} conflicts")

    if best_conflicts == 0:
        print("*** FOUND RX ***")
        break

print(f"\nRX: {''.join(chr_idx(r) for r in best_RX)}")
print(f"Conflicts: {best_conflicts}")

# Verify and show T
consistent, partial_T = verify_rx_with_sample(best_RX)
print(f"Consistent: {consistent}")
print(f"Partial T ({len(partial_T)} entries):")
