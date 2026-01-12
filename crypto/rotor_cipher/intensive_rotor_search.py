#!/usr/bin/env python3
"""
Intensive search for each rotor from its first-position groups.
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

Z_NOTCH = 2

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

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

def is_z_corrupted(order, r0_start, pos_in_msg):
    if order[0] != 'Z': return False
    for i in range(pos_in_msg + 1):
        z_pos_before_step = (r0_start + i) % N
        if z_pos_before_step == Z_NOTCH and pos_in_msg >= i: return True
    return False

def build_complete_perms():
    days = parse_log()
    by_state = defaultdict(dict)

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = idx(setting[0])
        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                if is_z_corrupted(order, r0_start, pos_in_msg): continue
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

complete_perms = build_complete_perms()
print(f"Total complete permutations: {len(complete_perms)}")

# Build groups by first rotor
y_groups = []  # YZX order
z_groups = []  # ZXY and ZYX orders
x_groups = []  # XYZ and XZY orders

for (order, positions), perm in complete_perms.items():
    first_rotor = order[0]
    group_key = (order, positions[1], positions[2])

    if first_rotor == 'Y':
        y_groups.append((group_key, positions[0], perm))
    elif first_rotor == 'Z':
        z_groups.append((group_key, positions[0], perm))
    elif first_rotor == 'X':
        x_groups.append((group_key, positions[0], perm))

print(f"Y-first perms: {len(y_groups)}")
print(f"Z-first perms: {len(z_groups)}")
print(f"X-first perms: {len(x_groups)}")

def count_group_errors(R_base, perms_list):
    """Count errors for a rotor within a group of permutations."""
    # Group by (order, r1, r2)
    by_group = defaultdict(list)
    for group_key, r0_pos, perm in perms_list:
        by_group[group_key].append((r0_pos, perm))

    total_errors = 0
    for group_key, items in by_group.items():
        if len(items) < 2:
            continue

        # Compute Inner from first item
        r0_first, perm_first = items[0]
        R_perm = rotor_perm(R_base, r0_first)
        R_inv = inverse(R_perm)
        inner = compose(R_perm, compose(perm_first, R_inv))

        # Check all other items
        for r0, perm in items[1:]:
            R_perm = rotor_perm(R_base, r0)
            R_inv = inverse(R_perm)
            inner_check = compose(R_perm, compose(perm, R_inv))
            total_errors += sum(1 for i in range(N) if inner_check[i] != inner[i])

    return total_errors

def search_rotor(perms_list, name, iterations=50000):
    """Search for a rotor that minimizes errors."""
    print(f"\nSearching for R{name}...")

    best_errors = float('inf')
    best_R = None

    start = time.time()
    for trial in range(iterations):
        R = list(range(N))
        random.shuffle(R)
        e = count_group_errors(R, perms_list)

        # Hill climbing
        for _ in range(500):
            i, j = random.sample(range(N), 2)
            R[i], R[j] = R[j], R[i]
            new_e = count_group_errors(R, perms_list)
            if new_e <= e:
                e = new_e
            else:
                R[i], R[j] = R[j], R[i]

            if e == 0:
                break

        if e < best_errors:
            best_errors = e
            best_R = R[:]
            elapsed = time.time() - start
            print(f"  Trial {trial}: {e} errors ({elapsed:.1f}s)")

        if e == 0:
            break

    print(f"Best R{name}: {''.join(chr_idx(r) for r in best_R)} ({best_errors} errors)")
    return best_R, best_errors

# Search for each rotor
RY, y_errors = search_rotor(y_groups, 'Y', iterations=10000)
RZ, z_errors = search_rotor(z_groups, 'Z', iterations=10000)
RX, x_errors = search_rotor(x_groups, 'X', iterations=10000)

print("\n=== Results ===")
print(f"RX: {''.join(chr_idx(r) for r in RX)} ({x_errors} errors)")
print(f"RY: {''.join(chr_idx(r) for r in RY)} ({y_errors} errors)")
print(f"RZ: {''.join(chr_idx(r) for r in RZ)} ({z_errors} errors)")

# Now try to verify against sample
print("\n=== Testing against sample ===")
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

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

def encrypt_sample(RX, RY, RZ, Ref, x_notch, y_notch, z_notch=idx('C')):
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    matches = 0
    for i in range(len(sample_pt)):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        c = pb[idx(sample_pt[i])]
        X_fwd = rotor_perm(RX, x_pos)
        Y_fwd = rotor_perm(RY, y_pos)
        Z_fwd = rotor_perm(RZ, z_pos)
        c = Z_fwd[Y_fwd[X_fwd[c]]]
        c = Ref[c]
        X_inv = inverse(X_fwd)
        Y_inv = inverse(Y_fwd)
        Z_inv = inverse(Z_fwd)
        c = X_inv[Y_inv[Z_inv[c]]]
        c = pb[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

# Try to find Ref
print("Searching for Ref...")
best_matches = 0
best_config = None

start = time.time()
for trial in range(1000):
    Ref = random_reflector()

    for x_n in range(N):
        for y_n in range(N):
            m = encrypt_sample(RX, RY, RZ, Ref, x_n, y_n)
            if m > best_matches:
                best_matches = m
                best_config = (Ref[:], x_n, y_n)
                print(f"  Trial {trial}: {m}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

            if m == 35:
                break
        if best_matches == 35:
            break

    # Try mutating
    for _ in range(100):
        new_Ref = mutate_ref(Ref)
        for x_n in [best_config[1]] if best_config else range(N):
            for y_n in [best_config[2]] if best_config else range(N):
                m = encrypt_sample(RX, RY, RZ, new_Ref, x_n, y_n)
                if m > best_matches:
                    best_matches = m
                    best_config = (new_Ref[:], x_n, y_n)
                    Ref = new_Ref
                    print(f"  Trial {trial}: {m}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

    if best_matches == 35:
        print("*** SOLUTION FOUND! ***")
        break

    if time.time() - start > 120:
        break

if best_config:
    Ref, x_n, y_n = best_config
    print(f"\nBest: {best_matches}/35 matches")
    pairs = []
    seen = set()
    for i in range(N):
        if i not in seen and Ref[i] != i:
            pairs.append((chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i]))))
            seen.update([i, Ref[i]])
    pairs.sort()
    print(f"Ref: {pairs}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")
