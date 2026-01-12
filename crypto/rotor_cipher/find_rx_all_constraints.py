#!/usr/bin/env python3
"""
Find RX using ALL available constraints combined:
1. X-first group consistency (Inner should match within group)
2. Sample T consistency (all X positions should give same T)
3. YZX/ZYX/ZXY CoreRef -> Ref consistency (Ref should be same across groups)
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

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

# Build plugboard
pb_sample = list(range(N))
for a, b in sample_pb:
    pb_sample[idx(a)], pb_sample[idx(b)] = idx(b), idx(a)

# Sample mappings by X position
sample_mappings = {}
for i in range(len(sample_pt)):
    x_pos = (idx('O') + 1 + i) % N
    pt_after_pb = pb_sample[idx(sample_pt[i])]
    ct_after_pb = pb_sample[idx(sample_ct[i])]
    if x_pos not in sample_mappings:
        sample_mappings[x_pos] = {}
    sample_mappings[x_pos][pt_after_pb] = ct_after_pb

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
    by_state = defaultdict(dict)
    sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb_pairs: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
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
    return complete

def get_all_data():
    """Get all data structures needed for scoring."""
    complete_perms = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))

    # X-first groups (for Inner consistency)
    x_first_groups = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order[0] == 'X' and len(gd) >= 2:
            x_first_groups.append((order, r2, r3, gd))

    # CoreRef data from Y-first and Z-first groups (using known RY, RZ)
    core_refs = []  # List of (x_pos, CoreRef)
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if len(gd) < 1:
            continue

        r1_pos, perm = gd[0]

        if order == ('Y', 'Z', 'X'):
            z_pos, x_pos = r2, r3
            Y_perm = rotor_forward_perm(RY, r1_pos)
            Y_inv = compute_inverse(Y_perm)
            Inner = compose(Y_perm, compose(perm, Y_inv))
            Z_perm = rotor_forward_perm(RZ, z_pos)
            Z_inv = compute_inverse(Z_perm)
            CoreRef = compose(Z_perm, compose(Inner, Z_inv))
            core_refs.append((x_pos, CoreRef))

        elif order == ('Z', 'Y', 'X'):
            y_pos, x_pos = r2, r3
            Z_perm = rotor_forward_perm(RZ, r1_pos)
            Z_inv = compute_inverse(Z_perm)
            Inner = compose(Z_perm, compose(perm, Z_inv))
            Y_perm = rotor_forward_perm(RY, y_pos)
            Y_inv = compute_inverse(Y_perm)
            CoreRef = compose(Y_perm, compose(Inner, Y_inv))
            core_refs.append((x_pos, CoreRef))

        elif order == ('Z', 'X', 'Y'):
            x_pos, y_pos = r2, r3
            Z_perm = rotor_forward_perm(RZ, r1_pos)
            Z_inv = compute_inverse(Z_perm)
            Inner = compose(Z_perm, compose(perm, Z_inv))
            Y_perm = rotor_forward_perm(RY, y_pos)
            Y_inv = compute_inverse(Y_perm)
            CoreRef = compose(Y_perm, compose(Inner, Y_inv))
            core_refs.append((x_pos, CoreRef))

    return x_first_groups, core_refs

def score_all(RX, x_first_groups, core_refs):
    """Combined score from all constraints."""
    total_errors = 0

    # 1. X-first group Inner consistency
    for order, r2_pos, r3_pos, gd in x_first_groups:
        x1_pos, perm1 = gd[0]
        X1_perm = rotor_forward_perm(RX, x1_pos)
        X1_inv = compute_inverse(X1_perm)
        Inner = compose(X1_perm, compose(perm1, X1_inv))

        for xi_pos, permi in gd[1:]:
            Xi_perm = rotor_forward_perm(RX, xi_pos)
            Xi_inv = compute_inverse(Xi_perm)
            Inner_i = compose(Xi_perm, compose(permi, Xi_inv))
            total_errors += sum(1 for a, b in zip(Inner, Inner_i) if a != b)

    # 2. Sample T consistency
    computed_T = {}
    for x_pos, mappings in sample_mappings.items():
        X_perm = rotor_forward_perm(RX, x_pos)
        for m, c in mappings.items():
            t_input = X_perm[m]
            t_output = X_perm[c]
            if t_input in computed_T:
                if computed_T[t_input] != t_output:
                    total_errors += 1
            else:
                computed_T[t_input] = t_output

    # 3. CoreRef -> Ref consistency
    if len(core_refs) >= 2:
        x0, cr0 = core_refs[0]
        X0_perm = rotor_forward_perm(RX, x0)
        X0_inv = compute_inverse(X0_perm)
        Ref0 = compose(X0_perm, compose(cr0, X0_inv))

        for xi, cri in core_refs[1:]:
            Xi_perm = rotor_forward_perm(RX, xi)
            Xi_inv = compute_inverse(Xi_perm)
            Ref_i = compose(Xi_perm, compose(cri, Xi_inv))
            total_errors += sum(1 for a, b in zip(Ref0, Ref_i) if a != b)

    return total_errors

def search(x_first_groups, core_refs, max_time=300):
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_errors = score_all(best_RX, x_first_groups, core_refs)

    print(f"Initial: {best_errors} errors")

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1

        RX = list(range(N))
        random.shuffle(RX)
        errors = score_all(RX, x_first_groups, core_refs)

        no_improve = 0
        while no_improve < 15000:
            i, j = random.sample(range(N), 2)
            new_RX = RX[:]
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_errors = score_all(new_RX, x_first_groups, core_refs)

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
    x_first_groups, core_refs = get_all_data()

    print(f"X-first groups: {len(x_first_groups)}")
    print(f"CoreRef constraints: {len(core_refs)}")

    print("\n=== Searching for RX using ALL constraints ===")
    RX, errors = search(x_first_groups, core_refs, max_time=300)

    print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Errors: {errors}")

    # Verify each constraint type
    print("\n=== Breakdown ===")
    # X-first
    x_errs = 0
    for order, r2_pos, r3_pos, gd in x_first_groups:
        x1_pos, perm1 = gd[0]
        X1_perm = rotor_forward_perm(RX, x1_pos)
        X1_inv = compute_inverse(X1_perm)
        Inner = compose(X1_perm, compose(perm1, X1_inv))
        for xi_pos, permi in gd[1:]:
            Xi_perm = rotor_forward_perm(RX, xi_pos)
            Xi_inv = compute_inverse(Xi_perm)
            Inner_i = compose(Xi_perm, compose(permi, Xi_inv))
            x_errs += sum(1 for a, b in zip(Inner, Inner_i) if a != b)
    print(f"X-first group errors: {x_errs}")

    # Sample T
    t_errs = 0
    computed_T = {}
    for x_pos, mappings in sample_mappings.items():
        X_perm = rotor_forward_perm(RX, x_pos)
        for m, c in mappings.items():
            t_input = X_perm[m]
            t_output = X_perm[c]
            if t_input in computed_T:
                if computed_T[t_input] != t_output:
                    t_errs += 1
            else:
                computed_T[t_input] = t_output
    print(f"Sample T errors: {t_errs}")

    # CoreRef
    cr_errs = 0
    if len(core_refs) >= 2:
        x0, cr0 = core_refs[0]
        X0_perm = rotor_forward_perm(RX, x0)
        X0_inv = compute_inverse(X0_perm)
        Ref0 = compose(X0_perm, compose(cr0, X0_inv))
        for xi, cri in core_refs[1:]:
            Xi_perm = rotor_forward_perm(RX, xi)
            Xi_inv = compute_inverse(Xi_perm)
            Ref_i = compose(Xi_perm, compose(cri, Xi_inv))
            cr_errs += sum(1 for a, b in zip(Ref0, Ref_i) if a != b)
    print(f"CoreRef->Ref errors: {cr_errs}")
