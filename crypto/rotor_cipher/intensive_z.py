#!/usr/bin/env python3
"""
Intensive search for Z starting from best candidate.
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

def score_rotor(rotor, groups, rotor_name):
    relevant = [(gk, [(r1, p) for r1, p, _ in gd])
                for gk, gd in groups.items()
                if gk[0][0] == rotor_name and len(gd) >= 2]
    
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
        
        total_errors += group_errors
        if group_errors == 0:
            groups_ok += 1
    
    return groups_ok, len(relevant), total_errors

def exhaustive_2swap(rotor, groups, rotor_name):
    """Try all 2-swaps from current position."""
    best = rotor[:]
    _, _, best_errors = score_rotor(best, groups, rotor_name)
    
    improved = True
    while improved:
        improved = False
        for i in range(N):
            for j in range(i+1, N):
                candidate = best[:]
                candidate[i], candidate[j] = candidate[j], candidate[i]
                _, _, errors = score_rotor(candidate, groups, rotor_name)
                if errors < best_errors:
                    best = candidate
                    best_errors = errors
                    improved = True
                    print(f"  2-swap ({chr_idx(i)},{chr_idx(j)}): {best_errors} errors")
                    if best_errors == 0:
                        return best, best_errors
    
    return best, best_errors

def exhaustive_3swap(rotor, groups, rotor_name):
    """Try all 3-swaps (2 sequential 2-swaps)."""
    best = rotor[:]
    _, _, best_errors = score_rotor(best, groups, rotor_name)
    
    for i in range(N):
        for j in range(i+1, N):
            for k in range(j+1, N):
                # Try all permutations of (i,j,k) positions
                for perm in [(i,j,k), (i,k,j), (j,i,k), (j,k,i), (k,i,j), (k,j,i)]:
                    candidate = best[:]
                    candidate[i], candidate[j], candidate[k] = candidate[perm[0]], candidate[perm[1]], candidate[perm[2]]
                    # Fix: we need to permute values, not indices
                    candidate = best[:]
                    vals = [best[i], best[j], best[k]]
                    candidate[i] = vals[perm.index(i)] if i in perm else best[i]
                    # This is getting complex, let's simplify
                    
    # Simplified: try all 3-cycles
    for i in range(N):
        for j in range(i+1, N):
            for k in range(j+1, N):
                # Cycle i->j->k->i
                candidate = best[:]
                candidate[i], candidate[j], candidate[k] = best[k], best[i], best[j]
                _, _, errors = score_rotor(candidate, groups, rotor_name)
                if errors < best_errors:
                    best = candidate
                    best_errors = errors
                    print(f"  3-cycle ({chr_idx(i)},{chr_idx(j)},{chr_idx(k)}): {best_errors} errors")
                    if best_errors == 0:
                        return best, best_errors
                
                # Cycle i->k->j->i
                candidate = best[:]
                candidate[i], candidate[j], candidate[k] = best[j], best[k], best[i]
                _, _, errors = score_rotor(candidate, groups, rotor_name)
                if errors < best_errors:
                    best = candidate
                    best_errors = errors
                    print(f"  3-cycle ({chr_idx(i)},{chr_idx(k)},{chr_idx(j)}): {best_errors} errors")
                    if best_errors == 0:
                        return best, best_errors
    
    return best, best_errors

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

    # Best Z candidate from previous run
    RZ_str = "DJOYICGFRVBKQWENSTMZULXHAP"
    RZ = [idx(c) for c in RZ_str]
    
    ok, total, errors = score_rotor(RZ, groups, 'Z')
    print(f"\nStarting Z: {ok}/{total} groups, {errors} errors")
    print(f"  {''.join(chr_idx(r) for r in RZ)}")
    
    print("\n=== Exhaustive 2-swap search ===")
    RZ, errors = exhaustive_2swap(RZ, groups, 'Z')
    
    if errors > 0:
        print("\n=== Exhaustive 3-cycle search ===")
        RZ, errors = exhaustive_3swap(RZ, groups, 'Z')
    
    ok, total, errors = score_rotor(RZ, groups, 'Z')
    print(f"\nFinal Z: {ok}/{total} groups, {errors} errors")
    print(f"  {''.join(chr_idx(r) for r in RZ)}")

if __name__ == "__main__":
    main()
