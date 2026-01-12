#!/usr/bin/env python3
"""
Hybrid solver using log constraints + sample optimization.
Key insight: Log permutations have exactly 2 fixed points (reflector has 2 fixed points).
"""

import random
import time
import re
from collections import defaultdict
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb_sample = list(range(N))
for a, b in sample_pb_pairs:
    pb_sample[idx(a)], pb_sample[idx(b)] = idx(b), idx(a)

Z_NOTCH = 2

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def rotor_perm_at_pos(base, pos):
    return [(base[(i + pos) % N] - pos) % N for i in range(N)]

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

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
                    'setting': [idx(match.group(6)), idx(match.group(7)), idx(match.group(8))],
                    'messages': []
                }
                days.append(current_day)
        elif current_day and 'msg:' in line:
            match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match: current_day['messages'].append((match.group(1), match.group(2)))
    return days

def build_complete_perms():
    days = parse_log()
    by_state = defaultdict(dict)

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = setting[0]

        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                # Skip Z-first days where Z might step
                if order[0] == 'Z':
                    z_start = setting[0]
                    z_passes = any((z_start + i) % N == Z_NOTCH for i in range(pos_in_msg + 1))
                    if z_passes:
                        continue

                r0_pos = (r0_start + 1 + pos_in_msg) % N
                r1_pos = setting[1]
                r2_pos = setting[2]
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

def derive_rotor_from_group(group_data, rotor_name):
    """Derive first rotor from group of permutations at same Inner position."""
    if len(group_data) < 2:
        return None, float('inf')

    # Use first perm to derive Inner, check against others
    best_rotor = None
    best_errors = float('inf')

    for _ in range(100):  # Random restarts
        rotor = list(range(N))
        random.shuffle(rotor)

        # Compute errors
        total_errors = 0
        r0_pos0, perm0 = group_data[0]
        R0_perm = rotor_perm_at_pos(rotor, r0_pos0)
        R0_inv = inverse(R0_perm)
        Inner = compose(R0_perm, compose(perm0, R0_inv))

        for r0_pos, perm in group_data[1:]:
            R0_p = rotor_perm_at_pos(rotor, r0_pos)
            R0_p_inv = inverse(R0_p)
            expected = compose(R0_p_inv, compose(Inner, R0_p))
            total_errors += sum(1 for a, b in zip(expected, perm) if a != b)

        if total_errors < best_errors:
            best_errors = total_errors
            best_rotor = rotor[:]

        # Hill climb
        for _ in range(1000):
            i, j = random.sample(range(N), 2)
            rotor[i], rotor[j] = rotor[j], rotor[i]

            total_errors = 0
            R0_perm = rotor_perm_at_pos(rotor, r0_pos0)
            R0_inv = inverse(R0_perm)
            Inner = compose(R0_perm, compose(perm0, R0_inv))

            for r0_pos, perm in group_data[1:]:
                R0_p = rotor_perm_at_pos(rotor, r0_pos)
                R0_p_inv = inverse(R0_p)
                expected = compose(R0_p_inv, compose(Inner, R0_p))
                total_errors += sum(1 for a, b in zip(expected, perm) if a != b)

            if total_errors < best_errors:
                best_errors = total_errors
                best_rotor = rotor[:]
            elif total_errors > best_errors:
                rotor[i], rotor[j] = rotor[j], rotor[i]

            if best_errors == 0:
                return best_rotor, 0

    return best_rotor, best_errors

def get_positions(x_notch, y_notch, x_start, y_start, z_start, length):
    positions = []
    x_pos, y_pos, z_pos = x_start, y_start, z_start
    for _ in range(length):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb_sample[idx(sample_pt[i])]
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = pb_sample[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

def random_reflector_2fixed():
    letters = list(range(N))
    random.shuffle(letters)
    fixed = letters[:2]
    to_swap = letters[2:]
    ref = list(range(N))
    for i in range(0, 24, 2):
        a, b = to_swap[i], to_swap[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_ref_2fixed(ref):
    fixed = [i for i in range(N) if ref[i] == i]
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]

    if len(pairs) < 2:
        return ref

    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

print("=== Hybrid Solver ===\n")

# Load log data
print("Loading log data...")
complete_perms = build_complete_perms()
groups = get_groups(complete_perms)
print(f"Found {len(complete_perms)} complete perms in {len(groups)} groups\n")

# Derive rotors from Y-first and Z-first groups
print("Deriving rotors from log data...")

y_groups = {k: v for k, v in groups.items() if k[0][0] == 'Y'}
z_groups = {k: v for k, v in groups.items() if k[0][0] == 'Z'}

best_ry, ry_err = None, float('inf')
for key, gd in y_groups.items():
    rotor, err = derive_rotor_from_group(gd, 'Y')
    if rotor and err < ry_err:
        ry_err = err
        best_ry = rotor
print(f"Best RY from log: errors={ry_err}")

best_rz, rz_err = None, float('inf')
for key, gd in z_groups.items():
    rotor, err = derive_rotor_from_group(gd, 'Z')
    if rotor and err < rz_err:
        rz_err = err
        best_rz = rotor
print(f"Best RZ from log: errors={rz_err}\n")

# Use derived rotors as starting points
RY_start = best_ry if best_ry else [idx(c) for c in "EWJPHLXIGCNAZOMDRKFUYSVQTB"]
RZ_start = best_rz if best_rz else [idx(c) for c in "TZEOYSWVHLRAGMUDIJCPKBNXQF"]

print("Starting hill-climb search...")
print(f"RY start: {''.join(chr_idx(r) for r in RY_start)}")
print(f"RZ start: {''.join(chr_idx(r) for r in RZ_start)}\n")

best_score = 0
best_config = None
start = time.time()

while time.time() - start < 180:  # 3 minutes
    # Start with derived Y and Z, random X and Ref
    RX = list(range(N))
    random.shuffle(RX)
    RY = RY_start[:]
    RZ = RZ_start[:]
    Ref = random_reflector_2fixed()

    # Try all notch combinations
    for x_notch in range(N):
        for y_notch in range(N):
            score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

            # Hill climb
            no_improve = 0
            while no_improve < 500:
                choice = random.random()

                if choice < 0.4:
                    new_RX = mutate_perm(RX)
                    new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RX = new_RX
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                elif choice < 0.55:
                    new_RY = mutate_perm(RY)
                    new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RY = new_RY
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                elif choice < 0.70:
                    new_RZ = mutate_perm(RZ)
                    new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RZ = new_RZ
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                else:
                    new_Ref = mutate_ref_2fixed(Ref)
                    fixed = sum(1 for i in range(N) if new_Ref[i] == i)
                    if fixed == 2:
                        new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                        if new_score >= score:
                            Ref = new_Ref
                            no_improve = 0 if new_score > score else no_improve + 1
                            score = new_score
                        else:
                            no_improve += 1
                    else:
                        no_improve += 1

                if score == 35:
                    break

            if score > best_score:
                best_score = score
                best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch)
                fixed_pts = [chr_idx(i) for i in range(N) if Ref[i] == i]
                print(f"New best: {score}/35 at X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}, fixed={fixed_pts}")

            if score == 35:
                break
        if score == 35:
            break
    if score == 35:
        break

print(f"\n=== Final result ({time.time()-start:.1f}s) ===")
if best_config:
    RX, RY, RZ, Ref, x_n, y_n = best_config
    print(f"Best: {best_score}/35")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                   for i in range(N) if i < Ref[i]])
    fixed = [chr_idx(i) for i in range(N) if Ref[i] == i]
    print(f"Ref pairs (12): {pairs}")
    print(f"Fixed points (2): {fixed}")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

    if best_score == 35:
        ref_str = '_'.join(''.join(p) for p in pairs)
        rx_str = ''.join(chr_idx(r) for r in RX)
        ry_str = ''.join(chr_idx(r) for r in RY)
        rz_str = ''.join(chr_idx(r) for r in RZ)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
