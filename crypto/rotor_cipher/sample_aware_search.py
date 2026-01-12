#!/usr/bin/env python3
"""
Search for rotors using sample data with awareness of notch effects.
Key insight: Different notch positions create different group structures in the sample.
"""

import string
import random
import time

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

def get_sample_groups(x_notch, y_notch=25, z_notch=2):
    """Get sample characters grouped by (y, z) position."""
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    groups = {}  # (y, z) -> list of (char_idx, x_pos, a, b)

    for i in range(len(sample_pt)):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N

        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        key = (y_pos, z_pos)
        if key not in groups:
            groups[key] = []

        a = pb[idx(sample_pt[i])]
        b = pb[idx(sample_ct[i])]
        groups[key].append((i, x_pos, a, b))

    return groups

def count_inner_errors(X_base, group_chars):
    """Count errors for Inner consistency within a group."""
    inner_map = {}
    errors = 0

    for char_idx, x_pos, a, b in group_chars:
        X_perm = rotor_perm(X_base, x_pos)
        inner_in = X_perm[a]
        inner_out = X_perm[b]

        if inner_in in inner_map:
            if inner_map[inner_in] != inner_out:
                errors += 1
        else:
            inner_map[inner_in] = inner_out

    return errors, inner_map

def total_sample_errors(X_base, x_notch):
    """Count total errors across all sample groups."""
    groups = get_sample_groups(x_notch)
    total_errors = 0

    for (y, z), chars in groups.items():
        errors, _ = count_inner_errors(X_base, chars)
        total_errors += errors

    return total_errors

def search_X_for_notch(x_notch, iterations=5000):
    """Search for X that minimizes sample errors for a given X notch."""
    best_errors = float('inf')
    best_X = None

    for trial in range(iterations):
        X = list(range(N))
        random.shuffle(X)
        e = total_sample_errors(X, x_notch)

        for _ in range(100):
            i, j = random.sample(range(N), 2)
            X[i], X[j] = X[j], X[i]
            new_e = total_sample_errors(X, x_notch)
            if new_e <= e:
                e = new_e
            else:
                X[i], X[j] = X[j], X[i]

            if e == 0:
                break

        if e < best_errors:
            best_errors = e
            best_X = X[:]

        if e == 0:
            break

    return best_X, best_errors

print("=== Searching for X with different notch assumptions ===\n")

results = []
for x_notch in range(N):
    X, errors = search_X_for_notch(x_notch, iterations=1000)
    results.append((x_notch, errors, X))

    if errors == 0:
        print(f"X notch at {chr_idx(x_notch)}: 0 errors! X = {''.join(chr_idx(x) for x in X)}")
    elif errors <= 5:
        print(f"X notch at {chr_idx(x_notch)}: {errors} errors, X = {''.join(chr_idx(x) for x in X)}")

# Find best
best_notch, best_errors, best_X = min(results, key=lambda x: x[1])
print(f"\nBest: X notch at {chr_idx(best_notch)} with {best_errors} errors")
print(f"X = {''.join(chr_idx(x) for x in best_X)}")

# If we found 0-error X, try to derive Inner and then Y, Z, Ref
if best_errors == 0:
    print("\n=== Deriving Inner from sample ===")
    groups = get_sample_groups(best_notch)

    for (y, z), chars in sorted(groups.items()):
        _, inner_map = count_inner_errors(best_X, chars)
        print(f"\nGroup Y@{chr_idx(y)}, Z@{chr_idx(z)} ({len(chars)} chars):")
        print(f"  Inner partial: {len(inner_map)} mappings")

        # Try to complete Inner
        inner = list(range(N))
        for k, v in inner_map.items():
            inner[k] = v
        # Fill symmetrically
        for k, v in list(inner_map.items()):
            if inner[v] == v:  # v is still identity
                inner[v] = k

        # Check validity
        valid = all(inner[inner[i]] == i for i in range(N))
        fixed = sum(1 for i in range(N) if inner[i] == i)
        print(f"  Inner valid (involution): {valid}")
        print(f"  Inner fixed points: {fixed}")
        print(f"  Inner: {''.join(chr_idx(x) for x in inner)}")
