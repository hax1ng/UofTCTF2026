#!/usr/bin/env python3
"""
Find RX using known RY and RZ via YZX groups.

For YZX: CoreRef = Z(z) @ Y(y) @ M @ Y(y)^(-1) @ Z(z)^(-1) = X(x)^(-1) @ Ref @ X(x)
Ref = X(x) @ CoreRef @ X(x)^(-1) should be consistent across all groups.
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

# Known rotors
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"
RZ = [idx(c) for c in RZ_str]

Z_NOTCH = 2

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"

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
    if order[0] != 'Z':
        return False
    for i in range(pos_in_msg + 1):
        z_pos_before_step = (r0_start + i) % N
        if z_pos_before_step == Z_NOTCH:
            if pos_in_msg >= i:
                return True
    return False

def build_complete_perms():
    days = parse_log()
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
        r0_start = idx(setting[0])

        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                if is_z_corrupted(order, r0_start, pos_in_msg):
                    continue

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

def get_yzx_core_refs():
    """Get CoreRef values from YZX groups using known RY, RZ."""
    complete_perms = build_complete_perms()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r0, r1, r2) = key
        group_key = (order, r1, r2)
        groups[group_key].append((r0, perm))

    core_refs = []
    for gk, gd in groups.items():
        order, r1, r2 = gk
        if order == ('Y', 'Z', 'X'):
            # r0=Y pos, r1=Z pos, r2=X pos
            z_pos, x_pos = r1, r2
            # Use first perm
            y_pos, perm = gd[0]
            Y_perm = rotor_forward_perm(RY, y_pos)
            Y_inv = compute_inverse(Y_perm)
            Inner = compose(Y_perm, compose(perm, Y_inv))
            Z_perm = rotor_forward_perm(RZ, z_pos)
            Z_inv = compute_inverse(Z_perm)
            CoreRef = compose(Z_perm, compose(Inner, Z_inv))
            core_refs.append((x_pos, CoreRef))

    return core_refs, complete_perms

def score_rx(RX, core_refs):
    """Score RX by checking if Ref is consistent across all CoreRefs."""
    if len(core_refs) < 2:
        return 0

    x0, cr0 = core_refs[0]
    X0_perm = rotor_forward_perm(RX, x0)
    X0_inv = compute_inverse(X0_perm)
    Ref0 = compose(X0_perm, compose(cr0, X0_inv))

    total_errors = 0
    for xi, cri in core_refs[1:]:
        Xi_perm = rotor_forward_perm(RX, xi)
        Xi_inv = compute_inverse(Xi_perm)
        Ref_i = compose(Xi_perm, compose(cri, Xi_inv))
        total_errors += sum(1 for a, b in zip(Ref0, Ref_i) if a != b)

    return total_errors

def score_rx_with_x_groups(RX, complete_perms):
    """Also check X-first group consistency."""
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r0, r1, r2) = key
        group_key = (order, r1, r2)
        groups[group_key].append((r0, perm))

    total_errors = 0
    for gk, gd in groups.items():
        order, r1, r2 = gk
        if order[0] != 'X' or len(gd) < 2:
            continue

        x0_pos, perm0 = gd[0]
        X0_perm = rotor_forward_perm(RX, x0_pos)
        X0_inv = compute_inverse(X0_perm)
        Inner = compose(X0_perm, compose(perm0, X0_inv))

        for xi_pos, permi in gd[1:]:
            Xi_perm = rotor_forward_perm(RX, xi_pos)
            Xi_inv = compute_inverse(Xi_perm)
            Inner_i = compose(Xi_perm, compose(permi, Xi_inv))
            total_errors += sum(1 for a, b in zip(Inner, Inner_i) if a != b)

    return total_errors

def combined_score(RX, core_refs, complete_perms):
    """Combined score from YZX CoreRefs and X-first groups."""
    return score_rx(RX, core_refs) + score_rx_with_x_groups(RX, complete_perms)

def search_rx(core_refs, complete_perms, max_time=300):
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_errors = combined_score(best_RX, core_refs, complete_perms)

    print(f"Initial: {best_errors} errors")

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1

        RX = list(range(N))
        random.shuffle(RX)
        errors = combined_score(RX, core_refs, complete_perms)

        no_improve = 0
        while no_improve < 20000:
            i, j = random.sample(range(N), 2)
            new_RX = RX[:]
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_errors = combined_score(new_RX, core_refs, complete_perms)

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
    core_refs, complete_perms = get_yzx_core_refs()

    print(f"YZX CoreRefs: {len(core_refs)}")
    for x_pos, _ in core_refs:
        print(f"  x_pos={chr_idx(x_pos)}")

    print(f"\n=== Searching for RX ===")
    RX, errors = search_rx(core_refs, complete_perms, max_time=300)

    print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Errors: {errors}")

    print(f"\n=== Breakdown ===")
    print(f"YZX CoreRef errors: {score_rx(RX, core_refs)}")
    print(f"X-first group errors: {score_rx_with_x_groups(RX, complete_perms)}")

    print(f"\n=== Final Results ===")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {RY_str}")
    print(f"RZ: {RZ_str}")
