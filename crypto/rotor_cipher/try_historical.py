#!/usr/bin/env python3
"""
Try historical Enigma rotors as candidates.
"""

import string
import re
from collections import defaultdict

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

# Historical Enigma rotors
HISTORICAL_ROTORS = {
    'I':    "EKMFLGDQVZNTOWYHXUSPAIBRCJ",
    'II':   "AJDKSIRUXBLHWTMCQGZNPYFVOE",
    'III':  "BDFHJLCPRTXVZNYEIWGAKMUSQO",
    'IV':   "ESOVPZJAYQUIRHXLNFTGKDCMWB",
    'V':    "VZBRGITYUPSDNHLXAWMJQOFECK",
    'VI':   "JPGVOUMFYQBENHZRDKASXLICTW",
    'VII':  "NZJHGRCXMYSWBOUFAIVLPEKQDT",
    'VIII': "FKQHTLXOCBJSPDZRAMEWNIUYGV",
    'Beta': "LEYJVCNIXWPBQMDRTAKZGFUHOS",
    'Gamma':"FSOKANUERHMBTIYCWLQPZXVGJD",
    # Identity for testing
    'Identity': "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
}

# Historical reflectors
HISTORICAL_REFLECTORS = {
    'B':    "YRUHQSLDPXNGOKMIEBFZCWVJAT",
    'C':    "FVPJIAOYEDRZXWGCTKUQSBNMHL",
    'B_thin': "ENKQAUYWJICOPBLMDXZVFTHRGS",
    'C_thin': "RDOBJNTKVEHMLFCWZAXGYIPSUQ",
}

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
    if len(group_data) < 2:
        return True, 0
    r1_pos0, perm0 = group_data[0]
    R1_perm = rotor_forward_perm(rotor, r1_pos0)
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))
    errors = 0
    for r1_pos, perm in group_data[1:]:
        R1_p = rotor_forward_perm(rotor, r1_pos)
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        if expected != perm:
            errors += sum(1 for a, b in zip(expected, perm) if a != b)
    return errors == 0, errors

def score_rotor(rotor, groups, rotor_name):
    relevant = [(gk, [(r1, p) for r1, p, _ in gd])
                for gk, gd in groups.items()
                if gk[0][0] == rotor_name and len(gd) >= 2]
    total_errors = 0
    groups_ok = 0
    for _, gd in relevant:
        ok, errors = check_group_consistency(rotor, gd)
        total_errors += errors
        if ok:
            groups_ok += 1
    return groups_ok, len(relevant), total_errors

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

    print("\n=== Testing Historical Rotors ===")

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\nTesting as first rotor {rotor_name}:")
        
        for name, wiring in HISTORICAL_ROTORS.items():
            rotor = [idx(c) for c in wiring]
            ok, total, errors = score_rotor(rotor, groups, rotor_name)
            if errors < 300:  # Only show promising ones
                print(f"  {name}: {ok}/{total} groups OK, {errors} errors")

    # Also try all permutations of historical rotors for the full system
    print("\n=== Testing Full Historical Combinations ===")
    
    from itertools import permutations
    
    best_score = float('inf')
    best_combo = None
    
    rotor_names = list(HISTORICAL_ROTORS.keys())
    
    for rx_name in rotor_names:
        for ry_name in rotor_names:
            for rz_name in rotor_names:
                rx = [idx(c) for c in HISTORICAL_ROTORS[rx_name]]
                ry = [idx(c) for c in HISTORICAL_ROTORS[ry_name]]
                rz = [idx(c) for c in HISTORICAL_ROTORS[rz_name]]
                
                total_errors = 0
                for rotor_name, rotor in [('X', rx), ('Y', ry), ('Z', rz)]:
                    _, _, errors = score_rotor(rotor, groups, rotor_name)
                    total_errors += errors
                
                if total_errors < best_score:
                    best_score = total_errors
                    best_combo = (rx_name, ry_name, rz_name)
                    print(f"  ({rx_name}, {ry_name}, {rz_name}): {total_errors} total errors")

    print(f"\nBest historical combo: {best_combo} with {best_score} errors")

if __name__ == "__main__":
    main()
