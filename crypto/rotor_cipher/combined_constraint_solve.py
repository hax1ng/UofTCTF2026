#!/usr/bin/env python3
"""
Combined constraint solver using both sample and log data.

Key insight: Use log data to derive Inner permutations for Y-first groups,
then use sample to derive X constraints, and combine them.
"""

import string
import random
import time
import re
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

# Sample
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb_sample = list(range(N))
for a, b in sample_pb_pairs:
    pb_sample[idx(a)], pb_sample[idx(b)] = idx(b), idx(a)

# Z notch at C (idx=2)
Z_NOTCH = 2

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

def z_passes_notch(z_start, pos_in_msg):
    for i in range(pos_in_msg + 1):
        z_pos_before = (z_start + i) % N
        if z_pos_before == Z_NOTCH:
            return True
    return False

def build_complete_perms():
    """Build complete permutations from log (excluding Z-corrupted)."""
    days = parse_log()
    by_state = defaultdict(dict)

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = idx(setting[0])
        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                # Skip Z-corrupted data
                if order[0] == 'Z' and z_passes_notch(r0_start, pos_in_msg):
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
        groups[(order, r1, r2)].append((r0, perm))
    return groups

def score_rotor_consistency(rotor, groups, rotor_name):
    """Score how consistent rotor is across groups."""
    total_errors = 0
    for (order, r1, r2), gd in groups.items():
        if order[0] != rotor_name or len(gd) < 2:
            continue

        r0_pos0, perm0 = gd[0]
        R0_perm = rotor_perm(rotor, r0_pos0)
        R0_inv = inverse(R0_perm)
        Inner = compose(R0_perm, compose(perm0, R0_inv))

        for r0_pos, perm in gd[1:]:
            R0_p = rotor_perm(rotor, r0_pos)
            R0_p_inv = inverse(R0_p)
            expected = compose(R0_p_inv, compose(Inner, R0_p))
            total_errors += sum(1 for a, b in zip(expected, perm) if a != b)

    return total_errors

def search_rotor(groups, rotor_name, max_time=60):
    """Search for rotor that minimizes group errors."""
    best = list(range(N))
    random.shuffle(best)
    best_errors = score_rotor_consistency(best, groups, rotor_name)

    start = time.time()
    restarts = 0

    while time.time() - start < max_time:
        restarts += 1
        rotor = list(range(N))
        random.shuffle(rotor)
        errors = score_rotor_consistency(rotor, groups, rotor_name)

        for _ in range(10000):
            i, j = random.sample(range(N), 2)
            rotor[i], rotor[j] = rotor[j], rotor[i]
            new_errors = score_rotor_consistency(rotor, groups, rotor_name)
            if new_errors <= errors:
                errors = new_errors
            else:
                rotor[i], rotor[j] = rotor[j], rotor[i]

            if errors == 0:
                break

        if errors < best_errors:
            best_errors = errors
            best = rotor[:]
            print(f"  Restart {restarts}: {best_errors} errors")

        if best_errors == 0:
            break

    return best, best_errors

def sample_matches(RX, RY, RZ, Ref, x_notch, y_notch):
    """Count sample matches."""
    x_pos = idx('O')
    y_pos = idx('J')
    z_pos = idx('B')
    matches = 0

    for i in range(len(sample_pt)):
        x_was = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was:
            y_was = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was:
                z_pos = (z_pos + 1) % N

        c = pb_sample[idx(sample_pt[i])]
        X_p = rotor_perm(RX, x_pos)
        Y_p = rotor_perm(RY, y_pos)
        Z_p = rotor_perm(RZ, z_pos)
        X_inv = inverse(X_p)
        Y_inv = inverse(Y_p)
        Z_inv = inverse(Z_p)

        c = X_p[c]; c = Y_p[c]; c = Z_p[c]
        c = Ref[c]
        c = Z_inv[c]; c = Y_inv[c]; c = X_inv[c]
        c = pb_sample[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

def random_reflector():
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        ref[letters[i]], ref[letters[i+1]] = letters[i+1], letters[i]
    return ref

def mutate_ref(ref):
    new = ref[:]
    pairs = [(i, new[i]) for i in range(N) if i < new[i]]
    if len(pairs) >= 2:
        (a, b), (c, d) = random.sample(pairs, 2)
        new[a], new[c] = c, a
        new[b], new[d] = d, b
    return new

def main():
    print("=== Combined Constraint Solver ===\n")

    complete_perms = build_complete_perms()
    groups = get_groups(complete_perms)
    print(f"Loaded {len(complete_perms)} complete perms in {len(groups)} groups\n")

    # First find RY with 0 errors (Y-first groups)
    print("Searching for RY (Y-first groups)...")
    RY, ry_errors = search_rotor(groups, 'Y', max_time=30)
    print(f"RY: {''.join(chr_idx(r) for r in RY)} (errors: {ry_errors})\n")

    # Find RZ with 0 errors (Z-first groups, excluding corrupted)
    print("Searching for RZ (Z-first groups)...")
    RZ, rz_errors = search_rotor(groups, 'Z', max_time=30)
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)} (errors: {rz_errors})\n")

    if ry_errors > 0 or rz_errors > 0:
        print("Warning: rotors not fully consistent")

    # Now search for RX and Ref using sample
    print("Searching for RX and Ref using sample...")

    best_matches = 0
    best_config = None

    start = time.time()
    while time.time() - start < 120:
        RX = list(range(N))
        random.shuffle(RX)
        Ref = random_reflector()

        for x_n in range(N):
            for y_n in range(N):
                m = sample_matches(RX, RY, RZ, Ref, x_n, y_n)
                if m > best_matches:
                    best_matches = m
                    best_config = (RX[:], Ref[:], x_n, y_n)
                    print(f"  {m}/35 matches (X@{chr_idx(x_n)}, Y@{chr_idx(y_n)})")

                    if m == 35:
                        break
            if best_matches == 35:
                break

        # Hill climb
        if best_config:
            RX, Ref, x_n, y_n = best_config
            for _ in range(100):
                # Mutate RX
                i, j = random.sample(range(N), 2)
                RX[i], RX[j] = RX[j], RX[i]
                m = sample_matches(RX, RY, RZ, Ref, x_n, y_n)
                if m > best_matches:
                    best_matches = m
                    best_config = (RX[:], Ref[:], x_n, y_n)
                    print(f"  {m}/35 (X swap)")
                elif m < best_matches - 2:
                    RX[i], RX[j] = RX[j], RX[i]

                # Mutate Ref
                new_ref = mutate_ref(Ref)
                m = sample_matches(RX, RY, RZ, new_ref, x_n, y_n)
                if m > best_matches:
                    best_matches = m
                    Ref = new_ref
                    best_config = (RX[:], Ref[:], x_n, y_n)
                    print(f"  {m}/35 (Ref swap)")

        if best_matches == 35:
            break

    print(f"\n=== Final Result ===")
    if best_config:
        RX, Ref, x_n, y_n = best_config
        print(f"Best: {best_matches}/35 matches")
        print(f"RX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
        pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                       for i in range(N) if i < Ref[i]])
        print(f"Ref: {pairs}")
        print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")

if __name__ == "__main__":
    main()
