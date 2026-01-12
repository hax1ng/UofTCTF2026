#!/usr/bin/env python3
"""
Final search for all rotors with proper notch handling.

Known:
- Z notch at C (position 2) - only affects Z-first data
- Exclude Z@D from Day 4's ZXY data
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

# Z notch at C (position 2)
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
    """Check if this data point is corrupted by Z notch."""
    if order[0] != 'Z':
        return False
    # Before encrypting char i, Z rotates from position (r0_start + i) to (r0_start + i + 1).
    # If Z was at notch before rotation, second rotor steps.
    # So char i onwards has the stepped second rotor.
    for i in range(pos_in_msg + 1):
        z_pos_before_step = (r0_start + i) % N
        if z_pos_before_step == Z_NOTCH:
            # Z was at notch before rotating for char i, so char i onwards is corrupted
            if pos_in_msg >= i:
                return True
    return False

def build_complete_perms():
    """Build complete permutations, excluding notch-corrupted data."""
    days = parse_log()
    by_state = defaultdict(dict)

    # Sample data (XYZ order)
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]

    # Day data
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = idx(setting[0])

        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                # Skip corrupted data
                if is_z_corrupted(order, r0_start, pos_in_msg):
                    continue

                r0_pos = (r0_start + 1 + pos_in_msg) % N
                r1_pos = idx(setting[1])
                r2_pos = idx(setting[2])
                key = (order, (r0_pos, r1_pos, r2_pos))
                by_state[key][pb[idx(msg[pos_in_msg])]] = pb[idx(ct[pos_in_msg])]

    # Complete by symmetry
    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]

    return complete

def get_groups(complete_perms):
    """Group permutations by (order, r1_pos, r2_pos)."""
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r0, r1, r2) = key
        group_key = (order, r1, r2)
        groups[group_key].append((r0, perm))
    return groups

def score_rotor(rotor, groups, rotor_name):
    """Score rotor based on group consistency."""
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
            total_errors += sum(1 for a, b in zip(Inner, Inner_p) if a != b)

    return total_errors

def search_rotor(groups, rotor_name, max_time=180):
    best_rotor = list(range(N))
    random.shuffle(best_rotor)
    best_errors = score_rotor(best_rotor, groups, rotor_name)

    relevant = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == rotor_name and len(gd) >= 2]
    print(f"Searching {rotor_name}: {len(relevant)} groups")
    for gk, gd in relevant:
        print(f"  {gk}: {len(gd)} perms at R0 positions {[chr_idx(r0) for r0, _ in gd]}")
    print(f"Initial: {best_errors} errors")

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1

        rotor = list(range(N))
        random.shuffle(rotor)
        errors = score_rotor(rotor, groups, rotor_name)

        no_improve = 0
        while no_improve < 15000:
            i, j = random.sample(range(N), 2)
            new_rotor = rotor[:]
            new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]
            new_errors = score_rotor(new_rotor, groups, rotor_name)

            if new_errors < errors:
                rotor, errors = new_rotor, new_errors
                no_improve = 0
            else:
                no_improve += 1

            if errors == 0:
                break

        if errors < best_errors:
            best_errors = errors
            best_rotor = rotor[:]
            elapsed = time.time() - start
            print(f"Restart {restarts} ({elapsed:.1f}s): {best_errors} errors")
            if best_errors == 0:
                print(f"*** FOUND {rotor_name} ***")
                break

    return best_rotor, best_errors

if __name__ == "__main__":
    complete_perms = build_complete_perms()
    print(f"Complete permutations: {len(complete_perms)}")

    groups = get_groups(complete_perms)
    print(f"Total groups: {len(groups)}")

    # Search for Y first (known to work)
    print("\n=== Searching for RY ===")
    RY, errors_y = search_rotor(groups, 'Y', max_time=120)
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")

    # Search for Z
    print("\n=== Searching for RZ ===")
    RZ, errors_z = search_rotor(groups, 'Z', max_time=120)
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

    # Search for X
    print("\n=== Searching for RX ===")
    RX, errors_x = search_rotor(groups, 'X', max_time=180)
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")

    print("\n" + "="*50)
    print("FINAL RESULTS")
    print("="*50)
    print(f"RX: {''.join(chr_idx(r) for r in RX)} (errors: {errors_x})")
    print(f"RY: {''.join(chr_idx(r) for r in RY)} (errors: {errors_y})")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)} (errors: {errors_z})")
