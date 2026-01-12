#!/usr/bin/env python3
"""
Combined solver using ALL available data.

Strategy:
1. Build complete permutations from all sources
2. For each rotor, use groups where it's first
3. Score rotor candidates by consistency across all groups
4. Use hill climbing with smarter initialization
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

def check_group_consistency(rotor, group_data):
    """Check if rotor is consistent with all permutations in group."""
    if len(group_data) < 2:
        return True

    r1_pos0, perm0 = group_data[0]
    R1_perm = rotor_forward_perm(rotor, r1_pos0)
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

    for r1_pos, perm in group_data[1:]:
        R1_p = rotor_forward_perm(rotor, r1_pos)
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        if expected != perm:
            return False
    return True

def count_consistent_groups(rotor, groups, rotor_name):
    """Count how many groups this rotor is consistent with."""
    relevant = [(gk, [(r1, p) for r1, p, _ in gd])
                for gk, gd in groups.items()
                if gk[0][0] == rotor_name and len(gd) >= 2]

    count = sum(1 for _, gd in relevant if check_group_consistency(rotor, gd))
    return count, len(relevant)

def intensive_search(groups, rotor_name, time_limit=60):
    """Intensive search for rotor wiring."""
    print(f"\n=== Searching for rotor {rotor_name} ===")

    relevant = [(gk, [(r1, p) for r1, p, _ in gd])
                for gk, gd in groups.items()
                if gk[0][0] == rotor_name and len(gd) >= 2]

    n_groups = len(relevant)
    print(f"  {n_groups} relevant groups")

    if n_groups == 0:
        return None

    best_rotor = None
    best_score = 0

    start_time = time.time()

    # Phase 1: Random restarts with hill climbing
    iteration = 0
    while time.time() - start_time < time_limit:
        # Random start
        current = list(range(N))
        random.shuffle(current)

        # Hill climb
        current_score, _ = count_consistent_groups(current, groups, rotor_name)

        for _ in range(1000):
            # Try random swap
            i, j = random.sample(range(N), 2)
            candidate = current[:]
            candidate[i], candidate[j] = candidate[j], candidate[i]

            score, _ = count_consistent_groups(candidate, groups, rotor_name)

            if score >= current_score:
                current = candidate
                current_score = score

        if current_score > best_score:
            best_score = current_score
            best_rotor = current[:]
            print(f"  Iter {iteration}: {best_score}/{n_groups}")

            if best_score == n_groups:
                return best_rotor

        iteration += 1

    return best_rotor

def verify_full_solution(RX, RY, RZ, groups, complete_perms):
    """Verify that all three rotors are consistent with all data."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}

    errors = 0
    for key, perm in complete_perms.items():
        order, (p1, p2, p3) = key

        R1 = rotors[order[0]]
        R2 = rotors[order[1]]
        R3 = rotors[order[2]]

        # We don't know Ref yet, so can't fully verify
        # But we can check group consistency

    # Check group consistency for all rotors
    for rotor_name in ['X', 'Y', 'Z']:
        score, total = count_consistent_groups(rotors[rotor_name], groups, rotor_name)
        if score != total:
            print(f"  {rotor_name}: {score}/{total} groups")
            return False

    return True

def recover_reflector(RX, RY, RZ, groups, complete_perms):
    """Recover reflector from the rotors."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}

    # Pick a group to compute Inner
    for gk, gd in groups.items():
        order, r2, r3 = gk
        if len(gd) < 2:
            continue

        r1_name, r2_name, r3_name = order

        # Compute Inner from first permutation
        r1_pos0, perm0, _ = gd[0]
        R1 = rotors[r1_name]
        R1_perm = rotor_forward_perm(R1, r1_pos0)
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

        # Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2
        R2 = rotors[r2_name]
        R3 = rotors[r3_name]

        R2_perm = rotor_forward_perm(R2, r2)
        R3_perm = rotor_forward_perm(R3, r3)
        R2_perm_inv = compute_inverse(R2_perm)
        R3_perm_inv = compute_inverse(R3_perm)

        # Ref = R3 @ R2 @ Inner @ R2^(-1) @ R3^(-1)
        Ref = compose(R3_perm, compose(R2_perm, compose(Inner, compose(R2_perm_inv, R3_perm_inv))))

        # Verify Ref is an involution
        is_involution = all(Ref[Ref[i]] == i for i in range(N))
        fixed = [i for i in range(N) if Ref[i] == i]

        if is_involution:
            return Ref, fixed

    return None, None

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

    # Search for each rotor
    rotors = {}
    for rotor_name in ['X', 'Y', 'Z']:
        rotor = intensive_search(groups, rotor_name, time_limit=30)
        if rotor:
            score, total = count_consistent_groups(rotor, groups, rotor_name)
            if score == total:
                rotors[rotor_name] = rotor
                print(f"  FOUND {rotor_name}: {''.join(chr_idx(r) for r in rotor)}")
            else:
                print(f"  Best {rotor_name}: {score}/{total}")
        else:
            print(f"  Failed to find {rotor_name}")

    if len(rotors) == 3:
        print("\n" + "="*60)
        print("ALL ROTORS FOUND!")
        print("="*60)

        for name in ['X', 'Y', 'Z']:
            print(f"R{name}: {''.join(chr_idx(r) for r in rotors[name])}")

        # Recover reflector
        Ref, fixed = recover_reflector(rotors['X'], rotors['Y'], rotors['Z'], groups, complete_perms)

        if Ref:
            pairs = []
            seen = set()
            for i in range(N):
                if i not in seen and Ref[i] != i:
                    pairs.append((min(i, Ref[i]), max(i, Ref[i])))
                    seen.add(i)
                    seen.add(Ref[i])
            pairs.sort()

            print(f"\nReflector:")
            print(f"  Fixed points: {[chr_idx(f) for f in fixed]}")
            print(f"  Pairs: {[(chr_idx(a), chr_idx(b)) for a, b in pairs]}")

            # Format flag
            rx_str = ''.join(chr_idx(r) for r in rotors['X'])
            ry_str = ''.join(chr_idx(r) for r in rotors['Y'])
            rz_str = ''.join(chr_idx(r) for r in rotors['Z'])
            ref_str = "_".join(f"{chr_idx(a)}{chr_idx(b)}" for a, b in pairs)

            print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")

if __name__ == "__main__":
    main()
