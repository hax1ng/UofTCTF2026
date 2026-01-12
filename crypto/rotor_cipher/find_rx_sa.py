#!/usr/bin/env python3
"""
Find RX using simulated annealing with combined constraints.
"""

import string
import re
from collections import defaultdict
import random
import time
import math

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
    return complete

def get_x_first_groups():
    """Get X-first groups for direct consistency check."""
    complete_perms = parse_log()
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))

    x_groups = []
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if order[0] == 'X' and len(gd) >= 2:
            x_groups.append((order, r2, r3, gd))

    return x_groups

def score_x(RX, x_groups):
    """Score based on group consistency (Inner should be same within group)."""
    total_errors = 0

    for order, r2_pos, r3_pos, gd in x_groups:
        # Compute Inner from first perm
        x1_pos, perm1 = gd[0]
        X1_perm = rotor_forward_perm(RX, x1_pos)
        X1_inv = compute_inverse(X1_perm)
        Inner = compose(X1_perm, compose(perm1, X1_inv))

        # Check against other perms
        for xi_pos, permi in gd[1:]:
            Xi_perm = rotor_forward_perm(RX, xi_pos)
            Xi_inv = compute_inverse(Xi_perm)
            Inner_i = compose(Xi_perm, compose(permi, Xi_inv))
            total_errors += sum(1 for a, b in zip(Inner, Inner_i) if a != b)

    return total_errors

def simulated_annealing(x_groups, max_time=300, T_start=50.0, T_end=0.1):
    """Simulated annealing search for RX."""
    best_RX = list(range(N))
    random.shuffle(best_RX)
    best_errors = score_x(best_RX, x_groups)

    current_RX = best_RX[:]
    current_errors = best_errors

    print(f"Initial: {best_errors} errors")

    start = time.time()
    iterations = 0
    improvements = 0

    while time.time() - start < max_time:
        iterations += 1

        # Temperature schedule
        progress = (time.time() - start) / max_time
        T = T_start * ((T_end / T_start) ** progress)

        # Random swap
        i, j = random.sample(range(N), 2)
        new_RX = current_RX[:]
        new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
        new_errors = score_x(new_RX, x_groups)

        # Accept decision
        delta = new_errors - current_errors
        if delta < 0 or random.random() < math.exp(-delta / T):
            current_RX = new_RX
            current_errors = new_errors

            if current_errors < best_errors:
                best_errors = current_errors
                best_RX = current_RX[:]
                improvements += 1
                elapsed = time.time() - start
                print(f"Iter {iterations} ({elapsed:.1f}s, T={T:.2f}): {best_errors} errors")

                if best_errors == 0:
                    print("*** FOUND RX ***")
                    break

        # Periodic restart from best if stuck
        if iterations % 50000 == 0:
            current_RX = best_RX[:]
            current_errors = best_errors
            # Also try random restart sometimes
            if random.random() < 0.3:
                random.shuffle(current_RX)
                current_errors = score_x(current_RX, x_groups)

    return best_RX, best_errors

if __name__ == "__main__":
    x_groups = get_x_first_groups()

    print(f"X-first groups: {len(x_groups)}")
    total_pairs = sum(len(gd)*(len(gd)-1)//2 for _, _, _, gd in x_groups)
    print(f"Total pairwise comparisons: {total_pairs}")

    print("\n=== Simulated Annealing for RX ===")
    RX, errors = simulated_annealing(x_groups, max_time=300)

    print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Errors: {errors}")

    print(f"\nKnown rotors:")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {RY_str}")
    print(f"RZ: {RZ_str}")
