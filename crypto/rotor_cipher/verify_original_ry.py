#!/usr/bin/env python3
"""
Verify the original RY on clean data.
"""

import string
import re
from collections import defaultdict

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

# Original RY
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

# New RZ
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

def score_rotor(rotor, groups, rotor_name):
    relevant = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == rotor_name and len(gd) >= 2]
    total_errors = 0

    for gk, gd in relevant:
        r0_pos0, perm0 = gd[0]
        R0_perm0 = rotor_forward_perm(rotor, r0_pos0)
        R0_inv0 = compute_inverse(R0_perm0)
        Inner = compose(R0_perm0, compose(perm0, R0_inv0))

        for r0_pos, perm in gd[1:]:
            R0_perm = rotor_forward_perm(rotor, r0_pos)
            R0_inv = compute_inverse(R0_perm)
            Inner_p = compose(R0_perm, compose(perm, R0_inv))
            errors = sum(1 for a, b in zip(Inner, Inner_p) if a != b)
            total_errors += errors
            if errors > 0:
                print(f"  {gk}: {chr_idx(r0_pos0)} vs {chr_idx(r0_pos)}: {errors} errors")

    return total_errors

if __name__ == "__main__":
    complete_perms = build_complete_perms()
    groups = get_groups(complete_perms)

    print(f"Testing original RY: {RY_str}")
    y_errors = score_rotor(RY, groups, 'Y')
    print(f"Total Y errors: {y_errors}")

    print(f"\nTesting new RZ: {RZ_str}")
    z_errors = score_rotor(RZ, groups, 'Z')
    print(f"Total Z errors: {z_errors}")
