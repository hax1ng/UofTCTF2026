#!/usr/bin/env python3
"""
Combined search using both sample and log data.
"""

import string
import re
from collections import defaultdict
import random
import time

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

# Build plugboard
sample_pb_arr = list(range(N))
for a, b in sample_pb:
    sample_pb_arr[idx(a)], sample_pb_arr[idx(b)] = idx(b), idx(a)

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

Z_NOTCH = 2

def is_z_corrupted(order, r0_start, pos_in_msg):
    if order[0] != 'Z': return False
    for i in range(pos_in_msg + 1):
        z_pos_before_step = (r0_start + i) % N
        if z_pos_before_step == Z_NOTCH and pos_in_msg >= i: return True
    return False

def build_log_perms():
    """Build complete permutations from log."""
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

log_perms = build_log_perms()
print(f"Log: {len(log_perms)} complete permutations")

# Group log perms by first rotor
log_groups = defaultdict(list)
for (order, positions), perm in log_perms.items():
    first_rotor = order[0]
    key = (order, positions[1], positions[2])
    log_groups[(first_rotor, key)].append((positions[0], perm))

def compute_inner(RY, RZ, Ref, y_pos, z_pos, order):
    """Compute Inner for a given (y, z) and rotor order."""
    Y_perm = rotor_perm(RY, y_pos)
    Z_perm = rotor_perm(RZ, z_pos)
    Y_inv = inverse(Y_perm)
    Z_inv = inverse(Z_perm)

    # For XYZ: Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y
    # For XZY: Inner = Z^(-1) @ Y^(-1) @ Ref @ Y @ Z
    # etc.
    if order in [('X', 'Y', 'Z'), ('Y', 'Z', 'X'), ('Z', 'X', 'Y')]:
        # Second is Y or equivalent
        temp = compose(Z_perm, Y_perm)
        temp = compose(Ref, temp)
        temp = compose(Z_inv, temp)
        return compose(Y_inv, temp)
    else:
        # XZY, YXZ, ZYX - second is Z or X
        temp = compose(Y_perm, Z_perm)
        temp = compose(Ref, temp)
        temp = compose(Y_inv, temp)
        return compose(Z_inv, temp)

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    """Score against sample."""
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

        c = sample_pb_arr[idx(sample_pt[i])]
        X_fwd = rotor_perm(RX, x_pos)
        Y_fwd = rotor_perm(RY, y_pos)
        Z_fwd = rotor_perm(RZ, z_pos)
        c = Z_fwd[Y_fwd[X_fwd[c]]]
        c = Ref[c]
        X_inv = inverse(X_fwd)
        Y_inv = inverse(Y_fwd)
        Z_inv = inverse(Z_fwd)
        c = X_inv[Y_inv[Z_inv[c]]]
        c = sample_pb_arr[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

def log_errors(RX, RY, RZ, Ref):
    """Count errors in log data."""
    total = 0

    for (first_rotor, key), items in log_groups.items():
        order, r1, r2 = key
        if first_rotor == 'X':
            R_base = RX
        elif first_rotor == 'Y':
            R_base = RY
        else:
            R_base = RZ

        # Compute expected Inner
        if first_rotor == 'X':
            inner = compute_inner(RY, RZ, Ref, r1 if order[1] == 'Y' else r2,
                                  r2 if order[2] == 'Z' else r1, order)
        elif first_rotor == 'Y':
            inner = compute_inner(RY, RZ, Ref, r1 if order[1] == 'Z' else r2,
                                  r2 if order[2] == 'X' else r1, order)
        else:  # Z
            inner = compute_inner(RY, RZ, Ref, r1 if order[1] == 'X' else r2,
                                  r2 if order[2] == 'Y' else r1, order)

        for r0_pos, perm in items:
            R_perm = rotor_perm(R_base, r0_pos)
            R_inv = inverse(R_perm)
            computed_inner = compose(R_perm, compose(perm, R_inv))
            total += sum(1 for i in range(N) if computed_inner[i] != inner[i])

    return total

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

# Search
print("\n=== Combined search ===")
best_sample = 0
best_config = None

start = time.time()
for trial in range(200):
    RX = list(range(N)); random.shuffle(RX)
    RY = list(range(N)); random.shuffle(RY)
    RZ = list(range(N)); random.shuffle(RZ)
    Ref = random_reflector()

    # Hill climb
    for _ in range(500):
        choice = random.randint(0, 3)
        if choice == 0:
            new = RX[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if log_errors(new, RY, RZ, Ref) <= log_errors(RX, RY, RZ, Ref):
                RX = new
        elif choice == 1:
            new = RY[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if log_errors(RX, new, RZ, Ref) <= log_errors(RX, RY, RZ, Ref):
                RY = new
        elif choice == 2:
            new = RZ[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if log_errors(RX, RY, new, Ref) <= log_errors(RX, RY, RZ, Ref):
                RZ = new
        else:
            new = mutate_ref(Ref)
            if log_errors(RX, RY, RZ, new) <= log_errors(RX, RY, RZ, Ref):
                Ref = new

    # Check sample
    for x_n in range(N):
        for y_n in range(N):
            s = sample_score(RX, RY, RZ, Ref, x_n, y_n)
            if s > best_sample:
                best_sample = s
                best_config = (RX[:], RY[:], RZ[:], Ref[:], x_n, y_n)
                elapsed = time.time() - start
                print(f"Trial {trial} ({elapsed:.1f}s): {s}/35 matches, X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

            if s == 35:
                break
        if best_sample == 35:
            break
    if best_sample == 35:
        print("*** SOLUTION FOUND! ***")
        break

    if time.time() - start > 180:
        break

if best_config:
    RX, RY, RZ, Ref, x_n, y_n = best_config
    print(f"\nBest: {best_sample}/35 matches")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    pairs = []
    seen = set()
    for i in range(N):
        if i not in seen and Ref[i] != i:
            pairs.append((chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i]))))
            seen.update([i, Ref[i]])
    pairs.sort()
    print(f"Ref: {pairs}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")
