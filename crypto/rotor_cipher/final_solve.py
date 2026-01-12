#!/usr/bin/env python3
"""
Focused solver using algebraic constraints from log data.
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
                if order[0] == 'Z':
                    z_start = setting[0]
                    if any((z_start + i) % N == Z_NOTCH for i in range(pos_in_msg + 1)):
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

def derive_rotor_from_group(group_data, max_iters=20000):
    if len(group_data) < 2:
        return None, float('inf')

    best_rotor = None
    best_errors = float('inf')
    r0_pos0, perm0 = group_data[0]

    for trial in range(50):
        rotor = list(range(N))
        random.shuffle(rotor)

        for _ in range(max_iters // 50):
            R0_perm = rotor_perm_at_pos(rotor, r0_pos0)
            R0_inv = inverse(R0_perm)
            Inner = compose(R0_perm, compose(perm0, R0_inv))

            total_errors = 0
            for r0_pos, perm in group_data[1:]:
                R0_p = rotor_perm_at_pos(rotor, r0_pos)
                R0_p_inv = inverse(R0_p)
                expected = compose(R0_p_inv, compose(Inner, R0_p))
                total_errors += sum(1 for a, b in zip(expected, perm) if a != b)

            if total_errors < best_errors:
                best_errors = total_errors
                best_rotor = rotor[:]

            if best_errors == 0:
                return best_rotor, 0

            i, j = random.sample(range(N), 2)
            rotor[i], rotor[j] = rotor[j], rotor[i]

            R0_perm = rotor_perm_at_pos(rotor, r0_pos0)
            R0_inv = inverse(R0_perm)
            Inner = compose(R0_perm, compose(perm0, R0_inv))

            new_errors = 0
            for r0_pos, perm in group_data[1:]:
                R0_p = rotor_perm_at_pos(rotor, r0_pos)
                R0_p_inv = inverse(R0_p)
                expected = compose(R0_p_inv, compose(Inner, R0_p))
                new_errors += sum(1 for a, b in zip(expected, perm) if a != b)

            if new_errors > total_errors:
                rotor[i], rotor[j] = rotor[j], rotor[i]

    return best_rotor, best_errors

def get_positions(x_notch, y_notch, x_start, y_start, z_start, length):
    positions = []
    x_pos, y_pos, z_pos = x_start, y_start, z_start
    for _ in range(length):
        x_was = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was:
            y_was = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was:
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

def random_reflector_2fixed(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(0, 24, 2):
        a, b = others[i], others[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_ref_2fixed(ref, f1, f2):
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

print("=== Final Solver ===", flush=True)

complete_perms = build_complete_perms()
groups = get_groups(complete_perms)
print(f"Loaded {len(complete_perms)} perms in {len(groups)} groups", flush=True)

y_groups = {k: v for k, v in groups.items() if k[0][0] == 'Y'}
z_groups = {k: v for k, v in groups.items() if k[0][0] == 'Z'}
x_groups = {k: v for k, v in groups.items() if k[0][0] == 'X'}

print(f"Deriving rotors from log groups...", flush=True)
ry_candidates = []
for key, gd in list(y_groups.items())[:3]:
    rotor, err = derive_rotor_from_group(gd)
    if rotor:
        ry_candidates.append((rotor, err))
        print(f"  RY from {key[0]}: errors={err}", flush=True)
ry_candidates.sort(key=lambda x: x[1])

rz_candidates = []
for key, gd in list(z_groups.items())[:3]:
    rotor, err = derive_rotor_from_group(gd)
    if rotor:
        rz_candidates.append((rotor, err))
        print(f"  RZ from {key[0]}: errors={err}", flush=True)
rz_candidates.sort(key=lambda x: x[1])

print(f"\nSearching for solution...", flush=True)

best_score = 0
best_config = None
start = time.time()

RY_base = ry_candidates[0][0] if ry_candidates else list(range(N))
RZ_base = rz_candidates[0][0] if rz_candidates else list(range(N))

for trial in range(500):
    if time.time() - start > 120:
        break

    f1 = random.randint(0, N-1)
    f2 = random.randint(0, N-1)
    if f1 == f2:
        continue
    if f1 > f2:
        f1, f2 = f2, f1

    RX = list(range(N))
    random.shuffle(RX)
    RY = RY_base[:]
    RZ = RZ_base[:]

    for x_notch in range(N):
        for y_notch in range(N):
            Ref = random_reflector_2fixed(f1, f2)
            score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

            no_improve = 0
            while no_improve < 2000:
                choice = random.random()

                if choice < 0.5:
                    new_RX = mutate_perm(RX)
                    new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RX = new_RX
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                elif choice < 0.65:
                    new_RY = mutate_perm(RY)
                    new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RY = new_RY
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                elif choice < 0.80:
                    new_RZ = mutate_perm(RZ)
                    new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RZ = new_RZ
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                else:
                    new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                    new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                    if new_score >= score:
                        Ref = new_Ref
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1

                if score == 35:
                    break

            if score > best_score:
                best_score = score
                best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
                print(f"New best: {score}/35 at X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)

            if score == 35:
                break
        if score == 35:
            break
    if score == 35:
        break

print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
if best_config:
    RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_config
    print(f"Best: {best_score}/35")
    rx_str = ''.join(chr_idx(r) for r in RX)
    ry_str = ''.join(chr_idx(r) for r in RY)
    rz_str = ''.join(chr_idx(r) for r in RZ)
    print(f"RX: {rx_str}")
    print(f"RY: {ry_str}")
    print(f"RZ: {rz_str}")
    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                   for i in range(N) if i < Ref[i]])
    print(f"Ref: {pairs}")

    if best_score == 35:
        ref_str = '_'.join(''.join(p) for p in pairs)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
