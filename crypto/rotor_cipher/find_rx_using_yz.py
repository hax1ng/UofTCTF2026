#!/usr/bin/env python3
"""
Find RX using Y-first groups (YZX, YXZ) where we know both RY and RZ.

For YZX groups:
- Inner = Y(y_pos) @ M @ Y(y_pos)^(-1) (computed from known RY)
- Inner = Z^(-1) @ X^(-1) @ Ref @ X @ Z
- CoreRef = Z @ Inner @ Z^(-1) = X^(-1) @ Ref @ X

Since we know RZ, we can compute CoreRef for each Y-first group.
Then search for RX that makes CoreRef consistent across groups with same X position.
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

def get_y_first_groups():
    """Get all Y-first groups (YZX and YXZ)."""
    complete_perms, sample_pt, sample_ct = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))

    y_first_groups = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order[0] == 'Y':
            y_first_groups.append((order, r2, r3, gd))

    return y_first_groups, complete_perms

def compute_inner_from_y_group(y_pos, perm):
    """Compute Inner = Y(y_pos) @ M @ Y(y_pos)^(-1)"""
    Y_perm = rotor_forward_perm(RY, y_pos)
    Y_inv = compute_inverse(Y_perm)
    Inner = compose(Y_perm, compose(perm, Y_inv))
    return Inner

def compute_core_ref_for_yzx(z_pos, inner):
    """For YZX: CoreRef = Z(z_pos) @ Inner @ Z(z_pos)^(-1)"""
    Z_perm = rotor_forward_perm(RZ, z_pos)
    Z_inv = compute_inverse(Z_perm)
    CoreRef = compose(Z_perm, compose(inner, Z_inv))
    return CoreRef

def compute_core_ref_for_yxz(x_pos, RX, inner):
    """For YXZ: CoreRef = X(x_pos) @ Inner @ X(x_pos)^(-1)"""
    X_perm = rotor_forward_perm(RX, x_pos)
    X_inv = compute_inverse(X_perm)
    CoreRef = compose(X_perm, compose(inner, X_inv))
    return CoreRef

def score_rx_using_y_groups(RX, y_first_groups):
    """
    Score RX based on consistency of CoreRef across Y-first groups.

    For YZX: CoreRef = X^(-1) @ Ref @ X, computed from known RY, RZ
    For YXZ: We need to derive Ref from CoreRef using RX, then check consistency
    """
    total_errors = 0

    # First, compute all CoreRef values from YZX groups (using known RY, RZ)
    core_refs_by_x_pos = defaultdict(list)

    for order, r2, r3, gd in y_first_groups:
        if order == ('Y', 'Z', 'X'):
            # YZX: r2=Z position, r3=X position
            z_pos, x_pos = r2, r3

            # Compute Inner from each perm using known RY
            for y_pos, perm in gd:
                inner = compute_inner_from_y_group(y_pos, perm)
                # CoreRef = Z @ Inner @ Z^(-1)
                core_ref = compute_core_ref_for_yzx(z_pos, inner)
                core_refs_by_x_pos[x_pos].append(core_ref)

    # Check consistency: all CoreRefs for same x_pos should give same Ref
    for x_pos, core_refs in core_refs_by_x_pos.items():
        if len(core_refs) < 2:
            continue

        # CoreRef = X^(-1) @ Ref @ X
        # Ref = X @ CoreRef @ X^(-1)
        X_perm = rotor_forward_perm(RX, x_pos)
        X_inv = compute_inverse(X_perm)

        # Compute Ref from first CoreRef
        Ref0 = compose(X_perm, compose(core_refs[0], X_inv))

        # Check against other CoreRefs
        for core_ref in core_refs[1:]:
            Ref_i = compose(X_perm, compose(core_ref, X_inv))
            total_errors += sum(1 for a, b in zip(Ref0, Ref_i) if a != b)

    return total_errors

def search_rx(y_first_groups, max_time=180):
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_errors = score_rx_using_y_groups(best_RX, y_first_groups)

    print(f"Initial: {best_errors} errors")

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1

        RX = list(range(N))
        random.shuffle(RX)
        errors = score_rx_using_y_groups(RX, y_first_groups)

        no_improve = 0
        while no_improve < 10000:
            i, j = random.sample(range(N), 2)
            new_RX = RX[:]
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_errors = score_rx_using_y_groups(new_RX, y_first_groups)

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
            print(f"Restart {restarts}: {best_errors} errors")

        if best_errors == 0:
            print("*** FOUND RX ***")
            break

    return best_RX, best_errors

if __name__ == "__main__":
    y_first_groups, complete_perms = get_y_first_groups()

    print(f"Y-first groups: {len(y_first_groups)}")
    for order, r2, r3, gd in y_first_groups:
        if order == ('Y', 'Z', 'X'):
            print(f"  {order} Z@{chr_idx(r2)}, X@{chr_idx(r3)}: {len(gd)} perms")
        elif order == ('Y', 'X', 'Z'):
            print(f"  {order} X@{chr_idx(r2)}, Z@{chr_idx(r3)}: {len(gd)} perms")

    print("\n=== Searching for RX using Y-first groups ===")
    RX, errors = search_rx(y_first_groups, max_time=180)

    print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Errors: {errors}")

    print(f"\nKnown rotors:")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {RY_str}")
    print(f"RZ: {RZ_str}")
