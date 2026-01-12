#!/usr/bin/env python3
"""
Continue beam search with RY fixed.
"""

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

def score_rotor_detailed(rotor, groups, rotor_name):
    relevant = [(gk, [(r1, p) for r1, p, _ in gd])
                for gk, gd in groups.items()
                if gk[0][0] == rotor_name and len(gd) >= 2]
    
    position_errors = [0] * N
    total_errors = 0
    groups_ok = 0
    
    for gk, gd in relevant:
        if len(gd) < 2:
            continue
        r1_pos0, perm0 = gd[0]
        R1_perm = rotor_forward_perm(rotor, r1_pos0)
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))
        
        group_errors = 0
        for r1_pos, perm in gd[1:]:
            R1_p = rotor_forward_perm(rotor, r1_pos)
            R1_p_inv = compute_inverse(R1_p)
            expected = compose(R1_p_inv, compose(Inner, R1_p))
            for i in range(N):
                if expected[i] != perm[i]:
                    group_errors += 1
                    position_errors[(i + r1_pos) % N] += 1
        
        total_errors += group_errors
        if group_errors == 0:
            groups_ok += 1
    
    return groups_ok, len(relevant), total_errors, position_errors

def targeted_mutations(rotor, position_errors, count=20):
    mutations = []
    pos_by_error = sorted(range(N), key=lambda i: position_errors[i], reverse=True)
    
    for _ in range(count):
        i = random.choice(pos_by_error[:10])
        j = random.choice(range(N))
        if i != j:
            new_rotor = rotor[:]
            new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]
            mutations.append(new_rotor)
    
    for _ in range(count // 2):
        i, j = random.sample(range(N), 2)
        new_rotor = rotor[:]
        new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]
        mutations.append(new_rotor)
    
    return mutations

def beam_search(groups, rotor_name, beam_width=100, max_iters=2000, time_limit=60, start_from=None):
    print(f"\n=== Beam search for rotor {rotor_name} ===")
    
    beam = []
    
    if start_from:
        # Start from given permutation with small mutations
        rotor = start_from[:]
        ok, total, errors, pos_errors = score_rotor_detailed(rotor, groups, rotor_name)
        heapq.heappush(beam, (errors, random.random(), rotor, pos_errors))
        for _ in range(beam_width - 1):
            new_rotor = rotor[:]
            i, j = random.sample(range(N), 2)
            new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]
            ok, total, errors, pos_errors = score_rotor_detailed(new_rotor, groups, rotor_name)
            heapq.heappush(beam, (errors, random.random(), new_rotor, pos_errors))
    else:
        for _ in range(beam_width):
            rotor = list(range(N))
            random.shuffle(rotor)
            ok, total, errors, pos_errors = score_rotor_detailed(rotor, groups, rotor_name)
            heapq.heappush(beam, (errors, random.random(), rotor, pos_errors))
    
    best_errors = beam[0][0]
    best_rotor = beam[0][2]
    
    print(f"  Initial best: {best_errors} errors")
    
    start_time = time.time()
    stall_count = 0
    
    for iteration in range(max_iters):
        if time.time() - start_time > time_limit:
            break
        
        candidates = []
        
        for errors, _, rotor, pos_errors in beam:
            mutations = targeted_mutations(rotor, pos_errors, count=15)
            for new_rotor in mutations:
                ok, total, new_errors, new_pos_errors = score_rotor_detailed(new_rotor, groups, rotor_name)
                heapq.heappush(candidates, (new_errors, random.random(), new_rotor, new_pos_errors))
        
        beam = []
        seen = set()
        while len(beam) < beam_width and candidates:
            item = heapq.heappop(candidates)
            rotor_tuple = tuple(item[2])
            if rotor_tuple not in seen:
                seen.add(rotor_tuple)
                beam.append(item)
        
        if not beam:
            break
        
        if beam[0][0] < best_errors:
            best_errors = beam[0][0]
            best_rotor = beam[0][2]
            print(f"  Iter {iteration}: {best_errors} errors")
            stall_count = 0
        else:
            stall_count += 1
        
        if best_errors == 0:
            break
        
        # Diversify if stalled
        if stall_count > 50:
            print(f"  Diversifying at iter {iteration}")
            for _ in range(beam_width // 4):
                rotor = list(range(N))
                random.shuffle(rotor)
                ok, total, errors, pos_errors = score_rotor_detailed(rotor, groups, rotor_name)
                beam.append((errors, random.random(), rotor, pos_errors))
            stall_count = 0
    
    ok, total, _, _ = score_rotor_detailed(best_rotor, groups, rotor_name)
    print(f"  Final: {ok}/{total} groups OK, {best_errors} errors")
    
    return best_rotor, best_errors

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        fixed = tuple(i for i in range(N) if perm[i] == i)
        groups[group_key].append((r1, perm, fixed))

    print(f"Built {len(complete_perms)} complete permutations in {len(groups)} groups")

    # RY is known
    RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
    RY = [idx(c) for c in RY_str]
    
    # Verify RY
    ok, total, errors, _ = score_rotor_detailed(RY, groups, 'Y')
    print(f"\nRY verification: {ok}/{total} groups, {errors} errors")
    
    # Search for X and Z with more iterations
    rotors = {'Y': RY}
    
    for rotor_name in ['X', 'Z']:
        rotor, errors = beam_search(groups, rotor_name, beam_width=150, max_iters=2000, time_limit=45)
        if errors == 0:
            rotors[rotor_name] = rotor
            print(f"  FOUND {rotor_name}: {''.join(chr_idx(r) for r in rotor)}")
        else:
            print(f"  Best {rotor_name}: {errors} errors")
            rotors[rotor_name] = rotor

    print("\n=== Results ===")
    for name in ['X', 'Y', 'Z']:
        rotor = rotors[name]
        ok, total, errors, _ = score_rotor_detailed(rotor, groups, name)
        status = "OK" if errors == 0 else f"{errors} errors"
        print(f"R{name}: {''.join(chr_idx(r) for r in rotor)} [{status}]")

if __name__ == "__main__":
    main()
