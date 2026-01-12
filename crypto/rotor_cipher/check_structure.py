#!/usr/bin/env python3
"""
Check if consecutive permutations have the same cycle structure.
If M_q = C^(-1) @ M_p @ C, they must have identical cycle structure.
"""

import string
import re
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def parse_log(filename):
    with open(filename, 'r') as f:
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
    return sample_pt, sample_ct, days

def build_complete_perms(days, sample_pt, sample_ct):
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

def get_cycle_structure(perm):
    """Get cycle structure as sorted tuple of cycle lengths."""
    seen = set()
    cycles = []

    for start in range(N):
        if start in seen:
            continue
        cycle = []
        i = start
        while i not in seen:
            seen.add(i)
            cycle.append(i)
            i = perm[i]
        cycles.append(len(cycle))

    return tuple(sorted(cycles))

def get_fixed_points(perm):
    return tuple(sorted(i for i in range(N) if perm[i] == i))

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm): inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    print("=== Checking cycle structure of consecutive permutations ===")

    for gk, gd in sorted(groups.items()):
        order, r2, r3 = gk
        sorted_gd = sorted(gd, key=lambda x: x[0])

        print(f"\nGroup {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")

        for i in range(len(sorted_gd) - 1):
            p, M_p, fixed_p = sorted_gd[i]
            q, M_q, fixed_q = sorted_gd[i + 1]

            if (q - p) % N != 1:
                continue

            struct_p = get_cycle_structure(M_p)
            struct_q = get_cycle_structure(M_q)

            if struct_p == struct_q:
                status = "OK"
            else:
                status = "MISMATCH!"

            print(f"  p={chr_idx(p)}: struct={struct_p}, fixed={[chr_idx(f) for f in fixed_p]}")
            print(f"  q={chr_idx(q)}: struct={struct_q}, fixed={[chr_idx(f) for f in fixed_q]}")
            print(f"  -> {status}")

    # Also check if all permutations in a group have same cycle structure
    print("\n\n=== Checking all perms in each group have same structure ===")

    for gk, gd in sorted(groups.items()):
        order, r2, r3 = gk
        structures = set()

        for r1, perm, _ in gd:
            struct = get_cycle_structure(perm)
            structures.add(struct)

        if len(structures) == 1:
            print(f"Group {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: ALL SAME {list(structures)[0]}")
        else:
            print(f"Group {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: MIXED! {structures}")

if __name__ == "__main__":
    main()
