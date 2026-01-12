#!/usr/bin/env python3
"""
Cross-group constraint solver.

Key insight: The same (RX, RY, RZ, Ref) must satisfy ALL groups.
Different orders (XYZ, XZY, YZX, ZXY, ZYX) create different Inner values.
The correct rotors must be consistent across ALL groups.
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

# Build groups
groups = defaultdict(list)
for (order, positions), perm in complete_perms.items():
    r1, r2 = positions[1], positions[2]
    groups[(order, r1, r2)].append((positions[0], perm))

# For XYZ at (_, Q, B): Inner = Y(Q)^(-1) @ Z(B)^(-1) @ Ref @ Z(B) @ Y(Q)
# For XZY at (_, D, V): Inner = Z(D)^(-1) @ Y(V)^(-1) @ Ref @ Y(V) @ Z(D)
# For YZX at (_, D, Q): Inner = Z(D)^(-1) @ X(Q)^(-1) @ Ref @ X(Q) @ Z(D)
# For ZXY at (_, R, T): Inner = X(R)^(-1) @ Y(T)^(-1) @ Ref @ Y(T) @ X(R)
# For ZYX at (_, D, L): Inner = Y(D)^(-1) @ X(L)^(-1) @ Ref @ X(L) @ Y(D)

def compute_inner_xyz(RY, RZ, Ref, y_pos, z_pos):
    """Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y for XYZ order"""
    Y_perm = rotor_perm(RY, y_pos)
    Z_perm = rotor_perm(RZ, z_pos)
    Y_inv = inverse(Y_perm)
    Z_inv = inverse(Z_perm)
    # Inner = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y
    temp = compose(Z_perm, Y_perm)
    temp = compose(Ref, temp)
    temp = compose(Z_inv, temp)
    return compose(Y_inv, temp)

def compute_inner_xzy(RY, RZ, Ref, z_pos, y_pos):
    """Inner = Z^(-1) @ Y^(-1) @ Ref @ Y @ Z for XZY order"""
    Y_perm = rotor_perm(RY, y_pos)
    Z_perm = rotor_perm(RZ, z_pos)
    Y_inv = inverse(Y_perm)
    Z_inv = inverse(Z_perm)
    # Inner = Z^(-1) @ Y^(-1) @ Ref @ Y @ Z
    temp = compose(Y_perm, Z_perm)
    temp = compose(Ref, temp)
    temp = compose(Y_inv, temp)
    return compose(Z_inv, temp)

def count_errors_with_inner(R_base, perms_list, expected_inner):
    """Count errors for first rotor given expected Inner."""
    errors = 0
    for r0_pos, perm in perms_list:
        R_perm = rotor_perm(R_base, r0_pos)
        R_inv = inverse(R_perm)
        computed_inner = compose(R_perm, compose(perm, R_inv))
        errors += sum(1 for i in range(N) if computed_inner[i] != expected_inner[i])
    return errors

def total_errors(RX, RY, RZ, Ref):
    """Compute total errors across all groups."""
    total = 0

    # XYZ at (Q, B)
    xyz_qb = [(positions[0], perm) for (order, positions), perm in complete_perms.items()
              if order == ('X', 'Y', 'Z') and positions[1] == idx('Q') and positions[2] == idx('B')]
    if xyz_qb:
        inner = compute_inner_xyz(RY, RZ, Ref, idx('Q'), idx('B'))
        total += count_errors_with_inner(RX, xyz_qb, inner)

    # XZY at (D, V)
    xzy_dv = [(positions[0], perm) for (order, positions), perm in complete_perms.items()
              if order == ('X', 'Z', 'Y') and positions[1] == idx('D') and positions[2] == idx('V')]
    if xzy_dv:
        inner = compute_inner_xzy(RY, RZ, Ref, idx('D'), idx('V'))
        total += count_errors_with_inner(RX, xzy_dv, inner)

    # XZY at (X, K)
    xzy_xk = [(positions[0], perm) for (order, positions), perm in complete_perms.items()
              if order == ('X', 'Z', 'Y') and positions[1] == idx('X') and positions[2] == idx('K')]
    if xzy_xk:
        inner = compute_inner_xzy(RY, RZ, Ref, idx('X'), idx('K'))
        total += count_errors_with_inner(RX, xzy_xk, inner)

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

def encrypt_sample(RX, RY, RZ, Ref, x_notch, y_notch, z_notch=idx('C')):
    """Encrypt sample and return number of matches."""
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    matches = 0
    for i in range(len(sample_pt)):
        # Rotate before encryption
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        # Encrypt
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

print("=== Cross-group constraint solver ===\n")

# Search
best_errors = float('inf')
best_matches = 0
best_config = None

start = time.time()
for trial in range(500):
    RX = list(range(N)); random.shuffle(RX)
    RY = list(range(N)); random.shuffle(RY)
    RZ = list(range(N)); random.shuffle(RZ)
    Ref = random_reflector()

    e = total_errors(RX, RY, RZ, Ref)

    # Hill climb on errors
    for _ in range(1000):
        choice = random.randint(0, 3)
        if choice == 0:
            new = RX[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if total_errors(new, RY, RZ, Ref) <= e:
                RX = new; e = total_errors(RX, RY, RZ, Ref)
        elif choice == 1:
            new = RY[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if total_errors(RX, new, RZ, Ref) <= e:
                RY = new; e = total_errors(RX, RY, RZ, Ref)
        elif choice == 2:
            new = RZ[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if total_errors(RX, RY, new, Ref) <= e:
                RZ = new; e = total_errors(RX, RY, RZ, Ref)
        else:
            new = mutate_ref(Ref)
            if total_errors(RX, RY, RZ, new) <= e:
                Ref = new; e = total_errors(RX, RY, RZ, Ref)

    if e < best_errors:
        best_errors = e
        print(f"Trial {trial}: {e} errors")

        # Check sample matches for different notch positions
        for x_n in range(N):
            for y_n in range(N):
                m = encrypt_sample(RX, RY, RZ, Ref, x_n, y_n)
                if m > best_matches:
                    best_matches = m
                    best_config = (RX[:], RY[:], RZ[:], Ref[:], x_n, y_n)
                    print(f"  -> {m}/35 matches at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")
                if m == 35:
                    print("*** SOLUTION FOUND! ***")
                    break
            if best_matches == 35: break
        if best_matches == 35: break

    if time.time() - start > 180:  # 3 min timeout
        break

print(f"\nBest: {best_errors} errors, {best_matches}/35 matches")
if best_config:
    RX, RY, RZ, Ref, x_n, y_n = best_config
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
