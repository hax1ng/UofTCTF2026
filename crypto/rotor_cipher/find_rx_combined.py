#!/usr/bin/env python3
"""
Find RX using combined constraints from both X-first and Y-first groups.

For X-first groups (XYZ, XZY):
- Inner = X @ M @ X^(-1) (consistent within group)
- For XYZ: Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y
  - Ref = Y @ Z @ Inner @ Z^(-1) @ Y^(-1)
- For XZY: Inner = Z^(-1) @ Y^(-1) @ Ref @ Y @ Z
  - Ref = Z @ Y @ Inner @ Y^(-1) @ Z^(-1)

For Y-first groups (YZX, YXZ):
- Inner = Y @ M @ Y^(-1) (from known RY)
- For YZX: Inner = Z^(-1) @ X^(-1) @ Ref @ X @ Z
  - CoreRef = Z @ Inner @ Z^(-1) = X^(-1) @ Ref @ X
  - Ref = X @ CoreRef @ X^(-1)

Constraint: All computed Refs should be the same.
"""

import string
import re
from collections import defaultdict
import random
import time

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

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()
    sample_pt = re.search(r'Sample Plaintext: ([A-Z]+)', content).group(1)
    sample_ct = re.search(r'Sample Ciphertext: ([A-Z]+)', content).group(1)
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
    by_state = defaultdict(dict)
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                positions = ((idx(setting[0]) + 1 + pos) % N, idx(setting[1]), idx(setting[2]))
                key = (order, positions)
                by_state[key][pb[idx(msg[pos])]] = pb[idx(ct[pos])]
    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]
    return complete, sample_pt, sample_ct

def get_all_constraints():
    """Get constraints from all group types."""
    complete_perms, sample_pt, sample_ct = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))

    constraints = []

    for gk, gd in groups.items():
        order, r2, r3 = gk
        if len(gd) < 2:
            continue

        # Use first perm to compute Inner
        r1_pos, perm = gd[0]

        if order[0] == 'X':
            # X-first: store (order, x_pos, y_pos or z_pos, z_pos or y_pos, perm)
            constraints.append(('X', order, r1_pos, r2, r3, perm, gd))

        elif order[0] == 'Y':
            # Y-first: compute Inner from known RY
            Y_perm = rotor_forward_perm(RY, r1_pos)
            Y_inv = compute_inverse(Y_perm)
            Inner = compose(Y_perm, compose(perm, Y_inv))

            if order == ('Y', 'Z', 'X'):
                # r2 = Z pos, r3 = X pos
                z_pos, x_pos = r2, r3
                Z_perm = rotor_forward_perm(RZ, z_pos)
                Z_inv = compute_inverse(Z_perm)
                CoreRef = compose(Z_perm, compose(Inner, Z_inv))
                # CoreRef = X^(-1) @ Ref @ X
                # Store: need to conjugate by X to get Ref
                constraints.append(('YZX', x_pos, CoreRef))

            elif order == ('Y', 'X', 'Z'):
                # r2 = X pos, r3 = Z pos
                x_pos, z_pos = r2, r3
                # Inner = X^(-1) @ Z^(-1) @ Ref @ Z @ X
                # Need to know RX to compute further - store for later
                constraints.append(('YXZ', order, x_pos, z_pos, Inner, gd))

        elif order[0] == 'Z':
            # Z-first: compute Inner from known RZ
            Z_perm = rotor_forward_perm(RZ, r1_pos)
            Z_inv = compute_inverse(Z_perm)
            Inner = compose(Z_perm, compose(perm, Z_inv))

            if order == ('Z', 'Y', 'X'):
                # r2 = Y pos, r3 = X pos
                y_pos, x_pos = r2, r3
                Y_perm = rotor_forward_perm(RY, y_pos)
                Y_inv = compute_inverse(Y_perm)
                CoreRef = compose(Y_perm, compose(Inner, Y_inv))
                # CoreRef = X^(-1) @ Ref @ X
                constraints.append(('ZYX', x_pos, CoreRef))

            elif order == ('Z', 'X', 'Y'):
                # r2 = X pos, r3 = Y pos
                x_pos, y_pos = r2, r3
                # Inner = X^(-1) @ Y^(-1) @ Ref @ Y @ X
                # Need to conjugate by Y (known) then by X
                Y_perm = rotor_forward_perm(RY, y_pos)
                Y_inv = compute_inverse(Y_perm)
                CoreRef = compose(Y_perm, compose(Inner, Y_inv))
                # CoreRef = X^(-1) @ Ref @ X
                constraints.append(('ZXY', x_pos, CoreRef))

    return constraints, groups, complete_perms

def score_rx(RX, constraints, groups):
    """
    Score RX by checking consistency of computed Ref across all constraints.
    """
    computed_refs = []

    for c in constraints:
        if c[0] in ('YZX', 'ZYX', 'ZXY'):
            # CoreRef = X^(-1) @ Ref @ X at known x_pos
            _, x_pos, CoreRef = c
            X_perm = rotor_forward_perm(RX, x_pos)
            X_inv = compute_inverse(X_perm)
            Ref = compose(X_perm, compose(CoreRef, X_inv))
            computed_refs.append(Ref)

        elif c[0] == 'X':
            # X-first: need to compute Inner from RX, then Ref from RY/RZ
            _, order, x_pos, r2, r3, perm, gd = c

            # Compute Inner = X @ M @ X^(-1)
            X_perm = rotor_forward_perm(RX, x_pos)
            X_inv = compute_inverse(X_perm)
            Inner = compose(X_perm, compose(perm, X_inv))

            if order == ('X', 'Y', 'Z'):
                # Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y
                # Ref = Y @ Z @ Inner @ Z^(-1) @ Y^(-1)
                y_pos, z_pos = r2, r3
                Y_perm = rotor_forward_perm(RY, y_pos)
                Y_inv = compute_inverse(Y_perm)
                Z_perm = rotor_forward_perm(RZ, z_pos)
                Z_inv = compute_inverse(Z_perm)
                temp = compose(Z_perm, compose(Inner, Z_inv))
                Ref = compose(Y_perm, compose(temp, Y_inv))
                computed_refs.append(Ref)

            elif order == ('X', 'Z', 'Y'):
                # Inner = Z^(-1) @ Y^(-1) @ Ref @ Y @ Z
                # Ref = Z @ Y @ Inner @ Y^(-1) @ Z^(-1)
                z_pos, y_pos = r2, r3
                Y_perm = rotor_forward_perm(RY, y_pos)
                Y_inv = compute_inverse(Y_perm)
                Z_perm = rotor_forward_perm(RZ, z_pos)
                Z_inv = compute_inverse(Z_perm)
                temp = compose(Y_perm, compose(Inner, Y_inv))
                Ref = compose(Z_perm, compose(temp, Z_inv))
                computed_refs.append(Ref)

    if len(computed_refs) < 2:
        return 0

    # Compare all computed Refs to the first
    Ref0 = computed_refs[0]
    total_errors = 0
    for Ref_i in computed_refs[1:]:
        total_errors += sum(1 for a, b in zip(Ref0, Ref_i) if a != b)

    return total_errors

def search_rx(constraints, groups, max_time=180):
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_errors = score_rx(best_RX, constraints, groups)

    print(f"Initial: {best_errors} errors")

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1

        RX = list(range(N))
        random.shuffle(RX)
        errors = score_rx(RX, constraints, groups)

        no_improve = 0
        while no_improve < 10000:
            i, j = random.sample(range(N), 2)
            new_RX = RX[:]
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_errors = score_rx(new_RX, constraints, groups)

            if new_errors < errors:
                RX, errors = new_RX, new_errors
                no_improve = 0
            else:
                no_improve += 1

            if errors == 0:
                break

        if errors < best_errors:
            best_errors = errors
            best_RX = RX[:]
            elapsed = time.time() - start
            print(f"Restart {restarts} ({elapsed:.1f}s): {best_errors} errors")

        if best_errors == 0:
            print("*** FOUND RX ***")
            break

    return best_RX, best_errors

if __name__ == "__main__":
    constraints, groups, complete_perms = get_all_constraints()

    print(f"Total constraints: {len(constraints)}")
    for c in constraints:
        if c[0] in ('YZX', 'ZYX', 'ZXY'):
            print(f"  {c[0]}: x_pos={chr_idx(c[1])}")
        elif c[0] == 'X':
            print(f"  {c[1]}: x_pos={chr_idx(c[2])}, r2={chr_idx(c[3])}, r3={chr_idx(c[4])}, {len(c[6])} perms")

    print("\n=== Searching for RX using combined constraints ===")
    RX, errors = search_rx(constraints, groups, max_time=180)

    print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Errors: {errors}")

    print(f"\nKnown rotors:")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {RY_str}")
    print(f"RZ: {RZ_str}")
