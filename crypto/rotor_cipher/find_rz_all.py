#!/usr/bin/env python3
"""
Find RZ using ALL Z-first groups (ZYX and ZXY).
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
    return complete

def get_z_first_groups():
    complete_perms = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))

    z_groups = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order[0] == 'Z' and len(gd) >= 2:
            z_groups.append((order, r2, r3, gd))

    return z_groups

def score_z(RZ, z_groups):
    total_errors = 0

    for order, r2_pos, r3_pos, gd in z_groups:
        z1_pos, perm1 = gd[0]
        Z1_perm = rotor_forward_perm(RZ, z1_pos)
        Z1_inv = compute_inverse(Z1_perm)
        Inner = compose(Z1_perm, compose(perm1, Z1_inv))

        for zi_pos, permi in gd[1:]:
            Zi_perm = rotor_forward_perm(RZ, zi_pos)
            Zi_inv = compute_inverse(Zi_perm)
            Inner_i = compose(Zi_perm, compose(permi, Zi_inv))
            total_errors += sum(1 for a, b in zip(Inner, Inner_i) if a != b)

    return total_errors

def search_z(z_groups, max_time=180):
    best_RZ = list(range(N))
    random.shuffle(best_RZ)
    best_errors = score_z(best_RZ, z_groups)

    print(f"Initial: {best_errors} errors")

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1

        RZ = list(range(N))
        random.shuffle(RZ)
        errors = score_z(RZ, z_groups)

        no_improve = 0
        while no_improve < 10000:
            i, j = random.sample(range(N), 2)
            new_RZ = RZ[:]
            new_RZ[i], new_RZ[j] = new_RZ[j], new_RZ[i]
            new_errors = score_z(new_RZ, z_groups)

            if new_errors < errors:
                RZ, errors = new_RZ, new_errors
                no_improve = 0
            else:
                no_improve += 1

            if errors == 0:
                break

        if errors < best_errors:
            best_errors = errors
            best_RZ = RZ[:]
            print(f"Restart {restarts}: {best_errors} errors")

        if best_errors == 0:
            print("*** FOUND RZ ***")
            break

    return best_RZ, best_errors

if __name__ == "__main__":
    z_groups = get_z_first_groups()

    print(f"Z-first groups: {len(z_groups)}")
    for order, r2, r3, gd in z_groups:
        print(f"  {order} R2@{chr_idx(r2)}, R3@{chr_idx(r3)}: {len(gd)} perms")

    print("\n=== Searching for RZ using ALL Z-first groups ===")
    RZ, errors = search_z(z_groups, max_time=180)

    print(f"\nRZ: {''.join(chr_idx(r) for r in RZ)}")
    print(f"Errors: {errors}")
