#!/usr/bin/env python3
"""
Analyze the structure of Inner permutations to find constraints.

Key insight: If i is a fixed point of Inner = Z^(-1) @ X^(-1) @ Ref @ X @ Z,
then X[Z[i]] is a fixed point of Ref.

Since Ref has exactly 2 fixed points, this constrains the solution.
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

# Known RY
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

def parse_and_get_inners():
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
    complete_perms = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete_perms[key] = [partial[i] for i in range(N)]

    # Get Y-groups with order YZX
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))

    inners = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order == ('Y', 'Z', 'X'):
            sorted_gd = sorted(gd, key=lambda x: x[0])
            r1_pos, perm = sorted_gd[0]
            RY_perm = rotor_forward_perm(RY, r1_pos)
            RY_perm_inv = compute_inverse(RY_perm)
            Inner = compose(RY_perm, compose(perm, RY_perm_inv))
            fixed = [i for i in range(N) if Inner[i] == i]
            inners.append((r2, r3, Inner, fixed))
    
    return inners, complete_perms

inners, complete_perms = parse_and_get_inners()

print("=== Inner permutations from YZX groups ===")
for r2, r3, Inner, fixed in inners:
    print(f"\nZ@{chr_idx(r2)}, X@{chr_idx(r3)}:")
    print(f"  Fixed points: {[chr_idx(f) for f in fixed]}")
    
    # Show full permutation
    inner_str = ''.join(chr_idx(Inner[i]) for i in range(N))
    print(f"  Inner: {inner_str}")
    
    # Cycle structure
    visited = [False] * N
    cycles = []
    for i in range(N):
        if not visited[i]:
            cycle = []
            j = i
            while not visited[j]:
                visited[j] = True
                cycle.append(j)
                j = Inner[j]
            cycles.append(len(cycle))
    cycles.sort()
    print(f"  Cycle structure: {cycles}")

print("\n=== Analysis ===")

# Check if Inner is an involution for each
print("\nInvolution check:")
for r2, r3, Inner, fixed in inners:
    is_inv = all(Inner[Inner[i]] == i for i in range(N))
    print(f"  Z@{chr_idx(r2)}, X@{chr_idx(r3)}: {is_inv}")

# For an involution, each non-fixed element pairs with another
# Fixed points of Inner correspond to X[Z[i]] being a fixed point of Ref
print("\nFixed point constraint:")
print("If i is fixed in Inner, then X[Z[i]] is fixed in Ref")
print("Ref has exactly 2 fixed points.")

# Common fixed points across all Inners
all_fixed = [set(fixed) for _, _, _, fixed in inners]
common_fixed = all_fixed[0].intersection(*all_fixed[1:])
print(f"\nCommon fixed points across all Inners: {[chr_idx(f) for f in common_fixed]}")

# Union of fixed points
union_fixed = all_fixed[0].union(*all_fixed[1:])
print(f"Union of fixed points: {[chr_idx(f) for f in union_fixed]}")
