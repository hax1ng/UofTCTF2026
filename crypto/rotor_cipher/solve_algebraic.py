#!/usr/bin/env python3
"""
Algebraic approach: Use complete permutations to derive rotor constraints.

For XYZ order at (x, y, z):
M = X(x)^(-1) @ Inner @ X(x) where Inner = Y(y)^(-1) @ Z(z)^(-1) @ Ref @ Z(z) @ Y(y)

For rotor at position p: X_p = T^(-p) @ X_base @ T^p (conjugate by cyclic shift)

Given two permutations M_a and M_b at positions a and b:
X_a @ M_a @ X_a^(-1) = X_b @ M_b @ X_b^(-1) = Inner

This constrains X_base.
"""

import string
import re
from collections import defaultdict
import numpy as np
from itertools import permutations
import random

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

Z_NOTCH = 2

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

def cyclic_shift(k):
    """Return cyclic left shift by k positions."""
    return [(i + k) % N for i in range(N)]

def rotor_perm(base, pos):
    """Compute rotor permutation at given position."""
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()
    days = []
    current_day = None
    for line in content.split('\n'):
        line = line.strip()
        if not line: continue
        if line[0].isdigit() and 'rotor:' in line:
            match = re.match(r"(\d+): rotor: \['([XYZ])', '([XYZ])', '([XYZ])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]", line)
            if match:
                current_day = {
                    'rotor_order': [match.group(2), match.group(3), match.group(4)],
                    'plugboard': list(re.findall(r"\('([A-Z])', '([A-Z])'\)", match.group(5))),
                    'setting': [match.group(6), match.group(7), match.group(8)],
                    'messages': []
                }
                days.append(current_day)
        elif current_day and 'msg:' in line:
            match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match: current_day['messages'].append((match.group(1), match.group(2)))
    return days

def is_z_corrupted(order, r0_start, pos_in_msg):
    if order[0] != 'Z': return False
    for i in range(pos_in_msg + 1):
        z_pos_before_step = (r0_start + i) % N
        if z_pos_before_step == Z_NOTCH and pos_in_msg >= i: return True
    return False

def build_complete_perms():
    days = parse_log()
    by_state = defaultdict(dict)

    sample_pb_list = sample_pb
    pb = list(range(N))
    for a, b in sample_pb_list: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = idx(setting[0])
        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                if is_z_corrupted(order, r0_start, pos_in_msg): continue
                r0_pos = (r0_start + 1 + pos_in_msg) % N
                r1_pos = idx(setting[1])
                r2_pos = idx(setting[2])
                key = (order, (r0_pos, r1_pos, r2_pos))
                by_state[key][pb[idx(msg[pos_in_msg])]] = pb[idx(ct[pos_in_msg])]

    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]

    return complete

complete_perms = build_complete_perms()

# Get XYZ perms at (Q, B) - 5 permutations
xyz_qb = [(p, perm) for (order, p), perm in complete_perms.items()
          if order == ('X', 'Y', 'Z') and p[1] == idx('Q') and p[2] == idx('B')]

print(f"XYZ at (_, Q, B): {len(xyz_qb)} permutations")
xyz_qb_dict = {p[0]: perm for p, perm in xyz_qb}

# Get XZY perms at (D, V) - 5 permutations
xzy_dv = [(p, perm) for (order, p), perm in complete_perms.items()
          if order == ('X', 'Z', 'Y') and p[1] == idx('D') and p[2] == idx('V')]

print(f"XZY at (_, D, V): {len(xzy_dv)} permutations")
xzy_dv_dict = {p[0]: perm for p, perm in xzy_dv}

# For XYZ at positions a and b:
# X_a @ M_a @ X_a^(-1) = Inner = X_b @ M_b @ X_b^(-1)
# Let R = X_a^(-1) @ X_b = X_base^(-1) @ T^(a-b) @ X_base
# Then R @ M_b @ R^(-1) = M_a

# For consecutive positions (a, b) where b = a+1:
# R_{a,a+1} = X_base^(-1) @ T^(-1) @ X_base

def derive_R_from_perms(M_a, M_b):
    """
    Given M_a = R^(-1) @ M_b @ R, find all R that satisfy this.
    This means R @ M_a = M_b @ R, i.e., R conjugates M_a to M_b.

    For permutations, this has solutions if M_a and M_b have the same cycle structure.
    """
    # Both should be self-inverse (13 2-cycles)
    # Try a meet-in-the-middle approach or direct search

    # For now, let's verify they have same cycle structure
    def cycle_structure(p):
        visited = [False] * N
        cycles = []
        for i in range(N):
            if visited[i]: continue
            cycle = []
            j = i
            while not visited[j]:
                visited[j] = True
                cycle.append(j)
                j = p[j]
            cycles.append(len(cycle))
        return sorted(cycles)

    cs_a = cycle_structure(M_a)
    cs_b = cycle_structure(M_b)
    return cs_a == cs_b

# Check cycle structures
if len(xyz_qb_dict) >= 2:
    positions = sorted(xyz_qb_dict.keys())
    print(f"\nXYZ positions: {[chr_idx(p) for p in positions]}")

    M_A = xyz_qb_dict.get(idx('A'))
    M_B = xyz_qb_dict.get(idx('B'))

    if M_A and M_B:
        print(f"M_A and M_B have same cycle structure: {derive_R_from_perms(M_A, M_B)}")

# Now let's try a different approach: use multiple orders to constrain rotors
# XYZ: M = X^(-1) @ Y^(-1) @ Z^(-1) @ Ref @ Z @ Y @ X
# XZY: M = X^(-1) @ Z^(-1) @ Y^(-1) @ Ref @ Y @ Z @ X
# YZX: M = Y^(-1) @ Z^(-1) @ X^(-1) @ Ref @ X @ Z @ Y
# etc.

# If we have XYZ at (x, Q, B) and YZX at (Q, D, x'), we can derive relationships

# Let's try: for YZX order at (D, Q) - gives us constraints on Y
yzx_dq = [(p, perm) for (order, p), perm in complete_perms.items()
          if order == ('Y', 'Z', 'X') and p[1] == idx('D') and p[2] == idx('Q')]

print(f"\nYZX at (_, D, Q): {len(yzx_dq)} permutations")
yzx_dq_dict = {p[0]: perm for p, perm in yzx_dq}

# Use a constraint solver approach:
# For each rotor order at fixed (r1, r2), the constraint is:
# R0(p1) @ M_p1 @ R0(p1)^(-1) = R0(p2) @ M_p2 @ R0(p2)^(-1)

# Let's derive the rotor from the constraint directly
print("\n=== Deriving X from XYZ group at (Q, B) ===")

# For positions A (0) and B (1):
# X(0) @ M_A @ X(0)^(-1) = X(1) @ M_B @ X(1)^(-1)
# X_0 = X_base (since X(0) = X_base for position 0)
# X_1 = [(X_base[(i+1) mod N] - 1) mod N for i]

# Let X_base[i] = x_i. Then:
# X_0[i] = x_i
# X_1[i] = (x_{(i+1) mod N} - 1) mod N

# The constraint is:
# For all j: X_0[M_A[X_0^(-1)[j]]] = X_1[M_B[X_1^(-1)[j]]]

# Let's denote M_A[i] = a_i and M_B[i] = b_i
# X_0^(-1)[j] = position where X_base equals j
# ...this is complex, let's try a direct search approach

def verify_X(X_base, perms_dict, y_pos, z_pos):
    """Verify that X_base makes all permutations in the group consistent."""
    positions = sorted(perms_dict.keys())
    if len(positions) < 2:
        return True

    # Compute Inner from first permutation
    x0 = positions[0]
    M0 = perms_dict[x0]
    X0 = rotor_perm(X_base, x0)
    X0_inv = inverse(X0)
    Inner = compose(X0, compose(M0, X0_inv))

    # Check all others
    for x in positions[1:]:
        M = perms_dict[x]
        Xx = rotor_perm(X_base, x)
        Xx_inv = inverse(Xx)
        Inner_check = compose(Xx, compose(M, Xx_inv))
        if Inner_check != Inner:
            return False

    return True

def count_errors(X_base, perms_dict):
    """Count position errors for a given X_base."""
    positions = sorted(perms_dict.keys())
    if len(positions) < 2:
        return 0

    # Compute Inner from first permutation
    x0 = positions[0]
    M0 = perms_dict[x0]
    X0 = rotor_perm(X_base, x0)
    X0_inv = inverse(X0)
    Inner = compose(X0, compose(M0, X0_inv))

    errors = 0
    for x in positions[1:]:
        M = perms_dict[x]
        Xx = rotor_perm(X_base, x)
        Xx_inv = inverse(Xx)
        Inner_check = compose(Xx, compose(M, Xx_inv))
        errors += sum(1 for i in range(N) if Inner_check[i] != Inner[i])

    return errors

# Search for X_base that makes XYZ group consistent
print("\nSearching for X_base...")
best_errors = float('inf')
best_X = None

for trial in range(100000):
    X_base = list(range(N))
    random.shuffle(X_base)

    e = count_errors(X_base, xyz_qb_dict)
    if e < best_errors:
        best_errors = e
        best_X = X_base[:]
        print(f"  Trial {trial}: {e} errors")

    if e == 0:
        print(f"*** Found X with 0 errors! ***")
        break

    # Hill climbing
    for _ in range(100):
        i, j = random.sample(range(N), 2)
        X_base[i], X_base[j] = X_base[j], X_base[i]
        new_e = count_errors(X_base, xyz_qb_dict)
        if new_e <= e:
            e = new_e
            if e < best_errors:
                best_errors = e
                best_X = X_base[:]
                print(f"  Trial {trial}: {e} errors")
            if e == 0:
                print(f"*** Found X with 0 errors! ***")
                break
        else:
            X_base[i], X_base[j] = X_base[j], X_base[i]

    if e == 0:
        break

if best_X:
    print(f"\nBest X_base: {''.join(chr_idx(x) for x in best_X)} ({best_errors} errors)")

    # Now verify this X against the sample
    print("\n=== Testing X against sample ===")

    # We also need Y and Z. Let's search for them too using their respective groups.
    # YZX at (_, D, Q) constrains Y
    print(f"\nYZX at (_, D, Q) positions: {sorted([chr_idx(p) for p in yzx_dq_dict.keys()])}")

    best_Y_errors = float('inf')
    best_Y = None
    for trial in range(10000):
        Y_base = list(range(N))
        random.shuffle(Y_base)
        e = count_errors(Y_base, yzx_dq_dict)
        if e < best_Y_errors:
            best_Y_errors = e
            best_Y = Y_base[:]

        for _ in range(100):
            i, j = random.sample(range(N), 2)
            Y_base[i], Y_base[j] = Y_base[j], Y_base[i]
            new_e = count_errors(Y_base, yzx_dq_dict)
            if new_e <= e:
                e = new_e
                if e < best_Y_errors:
                    best_Y_errors = e
                    best_Y = Y_base[:]
                if e == 0:
                    break
            else:
                Y_base[i], Y_base[j] = Y_base[j], Y_base[i]

        if e == 0:
            break

    if best_Y:
        print(f"Best Y_base: {''.join(chr_idx(y) for y in best_Y)} ({best_Y_errors} errors)")

    # ZXY at (_, R, T) or (_, S, G) constrains Z
    zxy_rt = [(p, perm) for (order, p), perm in complete_perms.items()
              if order == ('Z', 'X', 'Y') and p[1] == idx('R') and p[2] == idx('T')]
    zxy_rt_dict = {p[0]: perm for p, perm in zxy_rt}
    print(f"\nZXY at (_, R, T) positions: {sorted([chr_idx(p) for p in zxy_rt_dict.keys()])}")

    best_Z_errors = float('inf')
    best_Z = None
    for trial in range(10000):
        Z_base = list(range(N))
        random.shuffle(Z_base)
        e = count_errors(Z_base, zxy_rt_dict)
        if e < best_Z_errors:
            best_Z_errors = e
            best_Z = Z_base[:]

        for _ in range(100):
            i, j = random.sample(range(N), 2)
            Z_base[i], Z_base[j] = Z_base[j], Z_base[i]
            new_e = count_errors(Z_base, zxy_rt_dict)
            if new_e <= e:
                e = new_e
                if e < best_Z_errors:
                    best_Z_errors = e
                    best_Z = Z_base[:]
                if e == 0:
                    break
            else:
                Z_base[i], Z_base[j] = Z_base[j], Z_base[i]

        if e == 0:
            break

    if best_Z:
        print(f"Best Z_base: {''.join(chr_idx(z) for z in best_Z)} ({best_Z_errors} errors)")
