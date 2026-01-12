#!/usr/bin/env python3
"""
Derive Inner permutation from the sample, assuming no notches fire.
Then use Inner to constrain Y, Z, and Ref.
"""

import string
import random

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

# Build plugboard
pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
pb_inv = inverse(pb)

print("=== Deriving constraints from sample ===")
print(f"Plugboard: {sample_pb}")
print()

# For each sample character, the mapping is:
# pt -> pb -> X_fwd -> Y_fwd -> Z_fwd -> Ref -> Z_inv -> Y_inv -> X_inv -> pb -> ct
#
# Let a = pb[pt], b = pb[ct]
# Then a -> X_fwd -> Y_fwd -> Z_fwd -> Ref -> Z_inv -> Y_inv -> X_inv -> b
#
# If Y and Z don't change (no notches), then for all characters:
# M_x[a] = b where M_x = X^(-1) @ Inner @ X
# Inner = Y(J)^(-1) @ Z(B)^(-1) @ Ref @ Z(B) @ Y(J)

# Build partial M from sample
# Assuming no notches: X at position P + i for char i
print("Sample mappings (after plugboard):")
for i in range(len(sample_pt)):
    x_pos = (idx('O') + 1 + i) % N  # X steps before encryption
    a = pb[idx(sample_pt[i])]
    b = pb[idx(sample_ct[i])]
    print(f"  Char {i}: X@{chr_idx(x_pos)}, {chr_idx(a)} -> {chr_idx(b)}")

# We can try to derive Inner from the sample
# For each pair of positions (x1, x2) with same (y, z):
# X(x1) @ M_x1 @ X(x1)^(-1) = Inner = X(x2) @ M_x2 @ X(x2)^(-1)
#
# This gives us: M_x1 = X(x1)^(-1) @ X(x2) @ M_x2 @ X(x2)^(-1) @ X(x1)

print("\n=== Building constraints ===")

# For the sample (assuming no notches):
# We have 35 mappings a_i -> b_i at X positions x_i
# M_xi[a_i] = b_i for all i
# M_xi = X(xi)^(-1) @ Inner @ X(xi)
# So: Inner[X(xi)[a_i]] = X(xi)[b_i]

# If we knew X, we could compute Inner from these constraints.
# If we knew Inner, we could compute X from these constraints.

# Let's try to search for X such that the derived Inner is consistent.

def derive_inner_from_X(X_base, positions, mappings):
    """
    Given X_base and a list of (x_pos, a, b) tuples where M_x[a] = b,
    derive Inner. If consistent, all positions give the same Inner.
    """
    inner_constraints = {}  # inner[input] = output

    for x_pos, a, b in zip(positions, [m[0] for m in mappings], [m[1] for m in mappings]):
        X_perm = rotor_perm(X_base, x_pos)
        # M_x[a] = b means Inner[X[a]] = X[b]
        inner_in = X_perm[a]
        inner_out = X_perm[b]

        if inner_in in inner_constraints:
            if inner_constraints[inner_in] != inner_out:
                return None, sum(1 for k, v in inner_constraints.items() if k == inner_in and v != inner_out)
        inner_constraints[inner_in] = inner_out

    # Check if Inner is consistent (self-inverse, no fixed points)
    inner = list(range(N))
    for k, v in inner_constraints.items():
        inner[k] = v

    # Fill in missing using symmetry (since Inner should be self-inverse)
    for k, v in list(inner_constraints.items()):
        if v not in inner_constraints:
            inner[v] = k

    return inner, 0

# Sample positions and mappings
positions = [(idx('O') + 1 + i) % N for i in range(len(sample_pt))]
mappings = [(pb[idx(sample_pt[i])], pb[idx(sample_ct[i])]) for i in range(len(sample_pt))]

print(f"Sample has {len(set(positions))} unique X positions out of {len(positions)} chars")

# Search for X that gives consistent Inner
print("\nSearching for X...")
best_errors = float('inf')
best_X = None
best_Inner = None

for trial in range(10000):
    X = list(range(N))
    random.shuffle(X)

    # Count inconsistencies
    inner_constraints = {}
    errors = 0
    for x_pos, (a, b) in zip(positions, mappings):
        X_perm = rotor_perm(X, x_pos)
        inner_in = X_perm[a]
        inner_out = X_perm[b]
        if inner_in in inner_constraints:
            if inner_constraints[inner_in] != inner_out:
                errors += 1
        else:
            inner_constraints[inner_in] = inner_out

    # Hill climbing
    for _ in range(100):
        i, j = random.sample(range(N), 2)
        X[i], X[j] = X[j], X[i]

        inner_constraints2 = {}
        errors2 = 0
        for x_pos, (a, b) in zip(positions, mappings):
            X_perm = rotor_perm(X, x_pos)
            inner_in = X_perm[a]
            inner_out = X_perm[b]
            if inner_in in inner_constraints2:
                if inner_constraints2[inner_in] != inner_out:
                    errors2 += 1
            else:
                inner_constraints2[inner_in] = inner_out

        if errors2 <= errors:
            errors = errors2
            inner_constraints = inner_constraints2
        else:
            X[i], X[j] = X[j], X[i]

        if errors == 0:
            break

    if errors < best_errors:
        best_errors = errors
        best_X = X[:]

        # Try to construct Inner
        inner = list(range(N))
        for k, v in inner_constraints.items():
            inner[k] = v
        # Fill in symmetrically
        for k, v in list(inner_constraints.items()):
            if v not in inner_constraints and inner[v] == v:
                inner[v] = k
        best_Inner = inner[:]

        print(f"Trial {trial}: {errors} inconsistencies")

    if errors == 0:
        break

if best_X:
    print(f"\nBest X: {''.join(chr_idx(x) for x in best_X)} ({best_errors} errors)")

    # Show Inner
    print(f"Inner: {''.join(chr_idx(x) for x in best_Inner)}")

    # Verify Inner is valid (should be involution if fully constrained)
    valid_inner = True
    fixed_count = 0
    for i in range(N):
        if best_Inner[best_Inner[i]] != i:
            valid_inner = False
        if best_Inner[i] == i:
            fixed_count += 1

    print(f"Inner is involution: {valid_inner}")
    print(f"Inner fixed points: {fixed_count}")
