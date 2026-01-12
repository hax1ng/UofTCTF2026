#!/usr/bin/env python3
"""
Full search for all 4 components using combined log + sample scoring.
"""

import random
import time
import re
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

pb_sample = list(range(N))
for a, b in sample_pb:
    pb_sample[idx(a)], pb_sample[idx(b)] = idx(b), idx(a)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_perm(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

# Parse log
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

Z_NOTCH = 2  # Verified

def is_z_corrupted(order, r0_start, pos_in_msg):
    if order[0] != 'Z': return False
    for i in range(pos_in_msg + 1):
        z_pos_before = (r0_start + i) % N
        if z_pos_before == Z_NOTCH:
            return True
    return False

# Build complete permutations
def build_log_perms():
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
                if is_z_corrupted(order, r0_start, pos_in_msg):
                    continue
                r0_pos = (r0_start + 1 + pos_in_msg) % N
                r1_pos = idx(setting[1])
                r2_pos = idx(setting[2])
                key = (order, (r0_pos, r1_pos, r2_pos))
                by_state[key][pb[idx(msg[pos_in_msg])]] = pb[idx(ct[pos_in_msg])]
    complete = []
    for (order, positions), partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            perm = [partial[i] for i in range(N)]
            complete.append((order, positions, perm))
    return complete

log_perms = build_log_perms()
print(f"Loaded {len(log_perms)} complete permutations from log")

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

def compute_m(RX, RY, RZ, Ref, order, pos):
    """Compute expected encryption permutation."""
    r0_pos, r1_pos, r2_pos = pos
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}

    R0 = rotor_perm(rotors[order[0]], r0_pos)
    R1 = rotor_perm(rotors[order[1]], r1_pos)
    R2 = rotor_perm(rotors[order[2]], r2_pos)
    R0_inv = inverse(R0)
    R1_inv = inverse(R1)
    R2_inv = inverse(R2)

    # M = R0_inv @ R1_inv @ R2_inv @ Ref @ R2 @ R1 @ R0
    result = list(range(N))
    for i in range(N):
        c = R0[i]
        c = R1[c]
        c = R2[c]
        c = Ref[c]
        c = R2_inv[c]
        c = R1_inv[c]
        c = R0_inv[c]
        result[i] = c
    return result

def log_score(RX, RY, RZ, Ref):
    """Score against log data - lower is better."""
    errors = 0
    for order, pos, perm in log_perms:
        expected = compute_m(RX, RY, RZ, Ref, order, pos)
        errors += sum(1 for i in range(N) if expected[i] != perm[i])
    return errors

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    """Score against sample - higher is better."""
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])
    matches = 0
    for i in range(len(sample_pt)):
        x_prop = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_prop:
            y_prop = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_prop:
                z_pos = (z_pos + 1) % N

        c = pb_sample[idx(sample_pt[i])]
        X_fwd = rotor_perm(RX, x_pos)
        Y_fwd = rotor_perm(RY, y_pos)
        Z_fwd = rotor_perm(RZ, z_pos)
        X_inv = inverse(X_fwd)
        Y_inv = inverse(Y_fwd)
        Z_inv = inverse(Z_fwd)
        c = X_fwd[c]; c = Y_fwd[c]; c = Z_fwd[c]
        c = Ref[c]
        c = Z_inv[c]; c = Y_inv[c]; c = X_inv[c]
        c = pb_sample[c]
        if c == idx(sample_ct[i]):
            matches += 1
    return matches

print("\n=== Full Search ===")

best_log = float('inf')
best_sample = 0
best_config = None

start = time.time()

for trial in range(500):
    RX = list(range(N)); random.shuffle(RX)
    RY = list(range(N)); random.shuffle(RY)
    RZ = list(range(N)); random.shuffle(RZ)
    Ref = random_reflector()

    log_err = log_score(RX, RY, RZ, Ref)

    # Hill climb on log score
    for _ in range(200):
        choice = random.randint(0, 3)
        if choice == 0:
            i, j = random.sample(range(N), 2)
            RX[i], RX[j] = RX[j], RX[i]
            new_err = log_score(RX, RY, RZ, Ref)
            if new_err > log_err:
                RX[i], RX[j] = RX[j], RX[i]
            else:
                log_err = new_err
        elif choice == 1:
            i, j = random.sample(range(N), 2)
            RY[i], RY[j] = RY[j], RY[i]
            new_err = log_score(RX, RY, RZ, Ref)
            if new_err > log_err:
                RY[i], RY[j] = RY[j], RY[i]
            else:
                log_err = new_err
        elif choice == 2:
            i, j = random.sample(range(N), 2)
            RZ[i], RZ[j] = RZ[j], RZ[i]
            new_err = log_score(RX, RY, RZ, Ref)
            if new_err > log_err:
                RZ[i], RZ[j] = RZ[j], RZ[i]
            else:
                log_err = new_err
        else:
            new_ref = mutate_ref(Ref)
            new_err = log_score(RX, RY, RZ, new_ref)
            if new_err <= log_err:
                Ref = new_ref
                log_err = new_err

    # Check sample
    for x_n in range(N):
        for y_n in range(N):
            s = sample_score(RX, RY, RZ, Ref, x_n, y_n)
            if s > best_sample or (s == best_sample and log_err < best_log):
                best_sample = s
                best_log = log_err
                best_config = (RX[:], RY[:], RZ[:], Ref[:], x_n, y_n)
                print(f"Trial {trial}: log_err={log_err}, sample={s}/35, X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

            if s == 35:
                break
        if best_sample == 35:
            break

    if best_sample == 35:
        print("\n*** SOLUTION FOUND! ***")
        break

    if time.time() - start > 180:
        break

print(f"\nFinal: log_err={best_log}, sample={best_sample}/35")
if best_config:
    RX, RY, RZ, Ref, x_n, y_n = best_config
    print(f"RX = {''.join(chr_idx(r) for r in RX)}")
    print(f"RY = {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ = {''.join(chr_idx(r) for r in RZ)}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")
