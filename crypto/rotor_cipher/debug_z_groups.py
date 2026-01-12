#!/usr/bin/env python3
"""
Debug Z-first groups to find which one is inconsistent.
"""

import string
import re
from collections import defaultdict
import random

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

def score_individual_group(RZ, gd):
    """Score a single group."""
    z1_pos, perm1 = gd[0]
    Z1_perm = rotor_forward_perm(RZ, z1_pos)
    Z1_inv = compute_inverse(Z1_perm)
    Inner = compose(Z1_perm, compose(perm1, Z1_inv))

    errors = 0
    for zi_pos, permi in gd[1:]:
        Zi_perm = rotor_forward_perm(RZ, zi_pos)
        Zi_inv = compute_inverse(Zi_perm)
        Inner_i = compose(Zi_perm, compose(permi, Zi_inv))
        errors += sum(1 for a, b in zip(Inner, Inner_i) if a != b)

    return errors

def find_best_for_group(gd, max_iter=100000):
    """Find best RZ for a single group."""
    best_RZ = list(range(N))
    random.shuffle(best_RZ)
    best_errors = score_individual_group(best_RZ, gd)

    no_improve = 0
    for _ in range(max_iter):
        i, j = random.sample(range(N), 2)
        new_RZ = best_RZ[:]
        new_RZ[i], new_RZ[j] = new_RZ[j], new_RZ[i]
        new_errors = score_individual_group(new_RZ, gd)

        if new_errors < best_errors:
            best_errors = new_errors
            best_RZ = new_RZ
            no_improve = 0
        else:
            no_improve += 1

        if best_errors == 0 or no_improve > 10000:
            break

    return best_RZ, best_errors

if __name__ == "__main__":
    z_groups = get_z_first_groups()

    print("=== Testing each Z-first group individually ===")
    for order, r2, r3, gd in z_groups:
        RZ, errors = find_best_for_group(gd)
        print(f"{order} R2@{chr_idx(r2)}, R3@{chr_idx(r3)}: {len(gd)} perms -> min errors = {errors}")
        if errors == 0:
            print(f"  RZ: {''.join(chr_idx(r) for r in RZ)}")
