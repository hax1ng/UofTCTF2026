#!/usr/bin/env python3
"""
Extract rotor information directly from log permutations.

Key insight: When the first rotor is in different positions but the other two
are fixed, the permutations differ by conjugation with the first rotor.

P_a = R0_a^-1 @ Inner @ R0_a
P_b = R0_b^-1 @ Inner @ R0_b

So: P_a @ R0_a = R0_a^-1 @ Inner @ R0_a @ R0_a = R0_a^-1 @ Inner
And: R0_b @ P_b = R0_b @ R0_b^-1 @ Inner @ R0_b = Inner @ R0_b

This gives us: R0_a @ P_a = R0_a^-1 @ Inner and P_b @ R0_b^-1 = Inner @ R0_b^-1
So: R0_a @ P_a @ R0_b = R0_a^-1 @ Inner @ R0_b = (something related to R0 and Inner)

Actually, let's use a different approach:
P_a @ P_b^-1 = R0_a^-1 @ Inner @ R0_a @ R0_b^-1 @ Inner^-1 @ R0_b

This is a commutator-like expression that can reveal structure.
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

print("=== Log-based Rotor Extraction ===", flush=True)

complete_perms = build_complete_perms()
groups = get_groups(complete_perms)
print(f"Loaded {len(complete_perms)} complete perms in {len(groups)} groups", flush=True)

# Analyze group structure
for group_key, group_data in list(groups.items())[:3]:
    print(f"\nGroup {group_key}:", flush=True)
    print(f"  Positions: {[r0 for r0, _ in group_data]}", flush=True)
    
    if len(group_data) >= 2:
        # Compute pairwise quotients
        r0_a, perm_a = group_data[0]
        r0_b, perm_b = group_data[1]
        
        perm_a_inv = inverse(perm_a)
        quotient = compose(perm_a, perm_a_inv)  # Should be identity
        print(f"  Self-quotient check: {quotient == list(range(N))}", flush=True)
        
        # Compute P_a @ P_b^-1
        perm_b_inv = inverse(perm_b)
        diff = compose(perm_a, perm_b_inv)
        
        # Check cycle structure
        visited = [False] * N
        cycles = []
        for i in range(N):
            if not visited[i]:
                cycle = []
                j = i
                while not visited[j]:
                    visited[j] = True
                    cycle.append(j)
                    j = diff[j]
                cycles.append(len(cycle))
        print(f"  Diff cycle structure: {sorted(cycles, reverse=True)}", flush=True)

# Try exhaustive search with all derived info
print("\n=== Searching for solution ===", flush=True)

best_score = 0
best_config = None
start = time.time()

for trial in range(500):
    if time.time() - start > 180:
        break

    f1, f2 = random.sample(range(N), 2)
    if f1 > f2:
        f1, f2 = f2, f1

    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)

    for x_notch in range(N):
        for y_notch in range(N):
            Ref = random_reflector_2fixed(f1, f2)
            score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

            no_improve = 0
            while no_improve < 2000:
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
                elif choice < 0.6:
                    new_RY = mutate_perm(RY)
                    new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                    if new_score >= score:
                        RY = new_RY
                        no_improve = 0 if new_score > score else no_improve + 1
                        score = new_score
                    else:
                        no_improve += 1
                elif choice < 0.8:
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
