#!/usr/bin/env python3
"""
Find RX using Y-first groups (YZX) where we know both RY and RZ.

Key insight: For different Y-first groups at different x_pos values,
the computed Ref should be the same!

CoreRef_a = X(a)^(-1) @ Ref @ X(a)  (from group at x_pos=a)
CoreRef_b = X(b)^(-1) @ Ref @ X(b)  (from group at x_pos=b)

Constraint: X(a) @ CoreRef_a @ X(a)^(-1) = X(b) @ CoreRef_b @ X(b)^(-1) = Ref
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

def get_yzx_groups():
    """Get all YZX groups with their CoreRef values computed from known RY, RZ."""
    complete_perms, sample_pt, sample_ct = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))

    # Compute CoreRef for each YZX group
    yzx_core_refs = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order == ('Y', 'Z', 'X'):
            z_pos, x_pos = r2, r3
            # Use first perm to compute Inner
            y_pos, perm = gd[0]
            Y_perm = rotor_forward_perm(RY, y_pos)
            Y_inv = compute_inverse(Y_perm)
            Inner = compose(Y_perm, compose(perm, Y_inv))

            # Compute CoreRef = Z @ Inner @ Z^(-1)
            Z_perm = rotor_forward_perm(RZ, z_pos)
            Z_inv = compute_inverse(Z_perm)
            CoreRef = compose(Z_perm, compose(Inner, Z_inv))

            yzx_core_refs.append((x_pos, CoreRef))

    return yzx_core_refs

def score_rx(RX, yzx_core_refs):
    """
    Score RX by checking if Ref = X(x_pos) @ CoreRef @ X(x_pos)^(-1) is consistent
    across all groups.
    """
    if len(yzx_core_refs) < 2:
        return 0

    # Compute Ref from first group
    x_pos_0, core_ref_0 = yzx_core_refs[0]
    X0_perm = rotor_forward_perm(RX, x_pos_0)
    X0_inv = compute_inverse(X0_perm)
    Ref0 = compose(X0_perm, compose(core_ref_0, X0_inv))

    total_errors = 0

    # Check against other groups
    for x_pos_i, core_ref_i in yzx_core_refs[1:]:
        Xi_perm = rotor_forward_perm(RX, x_pos_i)
        Xi_inv = compute_inverse(Xi_perm)
        Ref_i = compose(Xi_perm, compose(core_ref_i, Xi_inv))
        total_errors += sum(1 for a, b in zip(Ref0, Ref_i) if a != b)

    return total_errors

def search_rx(yzx_core_refs, max_time=180):
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_errors = score_rx(best_RX, yzx_core_refs)

    print(f"Initial: {best_errors} errors")

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1

        RX = list(range(N))
        random.shuffle(RX)
        errors = score_rx(RX, yzx_core_refs)

        no_improve = 0
        while no_improve < 10000:
            i, j = random.sample(range(N), 2)
            new_RX = RX[:]
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_errors = score_rx(new_RX, yzx_core_refs)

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
    yzx_core_refs = get_yzx_groups()

    print(f"YZX groups (CoreRefs computed): {len(yzx_core_refs)}")
    for x_pos, core_ref in yzx_core_refs:
        print(f"  x_pos={chr_idx(x_pos)}")

    print("\n=== Searching for RX using YZX CoreRef consistency ===")
    RX, errors = search_rx(yzx_core_refs, max_time=180)

    print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Errors: {errors}")

    print(f"\nKnown rotors:")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {RY_str}")
    print(f"RZ: {RZ_str}")
