#!/usr/bin/env python3
"""
Find X notch by checking pairwise consistency within X groups.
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
                    'day': int(match.group(1)),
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

def get_groups(complete_perms):
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r0, r1, r2) = key
        group_key = (order, r1, r2)
        groups[group_key].append((r0, perm))
    return groups

def find_best_rx_for_pair(gd, i1, i2, max_iter=30000):
    """Find best RX for just two perms in a group."""
    p1 = gd[i1]
    p2 = gd[i2]

    def score(RX):
        x1_pos, perm1 = p1
        X1_perm = rotor_forward_perm(RX, x1_pos)
        X1_inv = compute_inverse(X1_perm)
        Inner1 = compose(X1_perm, compose(perm1, X1_inv))

        x2_pos, perm2 = p2
        X2_perm = rotor_forward_perm(RX, x2_pos)
        X2_inv = compute_inverse(X2_perm)
        Inner2 = compose(X2_perm, compose(perm2, X2_inv))

        return sum(1 for a, b in zip(Inner1, Inner2) if a != b)

    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_errors = score(best_RX)

    no_improve = 0
    while no_improve < max_iter:
        i, j = random.sample(range(N), 2)
        new_RX = best_RX[:]
        new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
        new_errors = score(new_RX)

        if new_errors < best_errors:
            best_errors = new_errors
            best_RX = new_RX
            no_improve = 0
        else:
            no_improve += 1

        if best_errors == 0:
            break

    return best_RX, best_errors

if __name__ == "__main__":
    complete_perms = build_complete_perms()
    groups = get_groups(complete_perms)

    print("=== Pairwise consistency in X-first groups ===")
    for gk, gd in groups.items():
        order, r1, r2 = gk
        if order[0] != 'X':
            continue
        print(f"\n{gk}: {len(gd)} perms at X positions {[chr_idx(x) for x, _ in gd]}")

        # Check each pair
        for i in range(len(gd)):
            for j in range(i+1, len(gd)):
                x1, _ = gd[i]
                x2, _ = gd[j]
                RX, errors = find_best_rx_for_pair(gd, i, j)
                status = "OK" if errors == 0 else f"BAD({errors})"
                print(f"  {chr_idx(x1)} vs {chr_idx(x2)}: {status}")
