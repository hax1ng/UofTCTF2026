#!/usr/bin/env python3
"""Find Z that works specifically for the failing group."""

import string
import re
from collections import defaultdict
import random
import time
import heapq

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

def parse_log(filename):
    with open(filename, 'r') as f:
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
    return sample_pt, sample_ct, days

def build_complete_perms(days, sample_pt, sample_ct):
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

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

def score_single_group(rotor, group_data):
    if len(group_data) < 2:
        return 0
    r1_pos0, perm0 = group_data[0]
    R1_perm = rotor_forward_perm(rotor, r1_pos0)
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))
    
    total_errors = 0
    for r1_pos, perm in group_data[1:]:
        R1_p = rotor_forward_perm(rotor, r1_pos)
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        total_errors += sum(1 for i in range(N) if expected[i] != perm[i])
    
    return total_errors

def score_all_z_groups(rotor, z_groups):
    return sum(score_single_group(rotor, gd) for _, gd in z_groups)

def beam_search_z(z_groups, target_group_idx, beam_width=200, max_iters=3000):
    """Search specifically targeting the failing group."""
    print(f"\n=== Beam search targeting group {target_group_idx} ===")
    
    target_gk, target_gd = z_groups[target_group_idx]
    print(f"Target group: {target_gk}")
    
    beam = []
    for _ in range(beam_width):
        rotor = list(range(N))
        random.shuffle(rotor)
        target_errors = score_single_group(rotor, target_gd)
        total_errors = score_all_z_groups(rotor, z_groups)
        heapq.heappush(beam, (target_errors, total_errors, random.random(), rotor))
    
    best_target = beam[0][0]
    best_total = beam[0][1]
    best_rotor = beam[0][3]
    
    print(f"Initial: target={best_target}, total={best_total}")
    
    for iteration in range(max_iters):
        candidates = []
        
        for target_errors, total_errors, _, rotor in beam:
            for _ in range(10):
                i, j = random.sample(range(N), 2)
                new_rotor = rotor[:]
                new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]
                new_target = score_single_group(new_rotor, target_gd)
                new_total = score_all_z_groups(new_rotor, z_groups)
                heapq.heappush(candidates, (new_target, new_total, random.random(), new_rotor))
        
        beam = []
        seen = set()
        while len(beam) < beam_width and candidates:
            item = heapq.heappop(candidates)
            rotor_tuple = tuple(item[3])
            if rotor_tuple not in seen:
                seen.add(rotor_tuple)
                beam.append(item)
        
        if beam[0][0] < best_target or (beam[0][0] == best_target and beam[0][1] < best_total):
            best_target = beam[0][0]
            best_total = beam[0][1]
            best_rotor = beam[0][3]
            print(f"Iter {iteration}: target={best_target}, total={best_total}")
        
        if best_target == 0 and best_total == 0:
            break
    
    print(f"Final: target={best_target}, total={best_total}")
    print(f"Rotor: {''.join(chr_idx(r) for r in best_rotor)}")
    
    return best_rotor, best_total

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        fixed = tuple(i for i in range(N) if perm[i] == i)
        groups[group_key].append((r1, perm, fixed))

    z_groups = [(gk, [(r1, p) for r1, p, _ in gd])
                for gk, gd in groups.items()
                if gk[0][0] == 'Z' and len(gd) >= 2]
    
    print(f"Z has {len(z_groups)} groups:")
    for i, (gk, gd) in enumerate(z_groups):
        order, r2, r3 = gk
        print(f"  {i}: {order} R2={chr_idx(r2)} R3={chr_idx(r3)}, {len(gd)} perms")
    
    # Find the failing group (R2=R, R3=T)
    target_idx = None
    for i, (gk, gd) in enumerate(z_groups):
        order, r2, r3 = gk
        if chr_idx(r2) == 'R' and chr_idx(r3) == 'T':
            target_idx = i
            break
    
    print(f"\nTarget group index: {target_idx}")
    
    # Search multiple times
    best_rotor = None
    best_total = float('inf')
    
    for trial in range(5):
        rotor, total = beam_search_z(z_groups, target_idx, beam_width=150, max_iters=1500)
        if total < best_total:
            best_total = total
            best_rotor = rotor
        if total == 0:
            break
    
    if best_rotor:
        print(f"\n=== Best Z found ===")
        print(f"RZ: {''.join(chr_idx(r) for r in best_rotor)}")
        print(f"Total errors: {best_total}")
        
        print("\nPer-group errors:")
        for gk, gd in z_groups:
            order, r2, r3 = gk
            errors = score_single_group(best_rotor, gd)
            print(f"  {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {errors} errors")

if __name__ == "__main__":
    main()
