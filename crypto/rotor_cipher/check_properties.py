#!/usr/bin/env python3
"""
Check properties of the cipher that might help solve it.
"""

import string
import re
from collections import defaultdict, Counter

ALPHA = string.ascii_uppercase
N = 26

def idx(c: str) -> int:
    return ord(c) - ord('A')

def chr_idx(i: int) -> str:
    return chr(ord('A') + i)

def parse_log(filename: str):
    days = []
    current_day = None
    sample_pt = None
    sample_ct = None

    with open(filename, 'r') as f:
        for line in f:
            line = line.strip()
            if line.startswith('Sample Plaintext:'):
                sample_pt = line.split(': ')[1]
            elif line.startswith('Sample Ciphertext:'):
                sample_ct = line.split(': ')[1]
            elif not line or line.startswith('Sample') or line.startswith('Begin'):
                continue
            elif line[0].isdigit() and 'rotor:' in line:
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
            elif current_day is not None and 'msg:' in line:
                match = re.match(r"\s*(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
                if match:
                    current_day['messages'].append((match.group(2), match.group(3)))

    return days, sample_pt, sample_ct

def main():
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    print("=== Checking cipher properties ===\n")

    # Check: Does any letter encrypt to itself?
    self_encrypt_count = 0
    total_chars = 0

    for day in days:
        for msg, ct in day['messages']:
            for i in range(len(msg)):
                total_chars += 1
                if msg[i] == ct[i]:
                    self_encrypt_count += 1

    for i in range(len(sample_pt)):
        total_chars += 1
        if sample_pt[i] == sample_ct[i]:
            self_encrypt_count += 1

    print(f"Self-encryptions: {self_encrypt_count}/{total_chars}")
    print(f"Percentage: {100*self_encrypt_count/total_chars:.2f}%")

    # Expected for random: 1/26 = 3.85%
    print(f"Expected for random: {100/26:.2f}%")

    # In standard Enigma with 13-pair reflector: 0% (never encrypts to self)
    # With 12-pair + 2 fixed: depends on configuration

    # Check: Is encryption involutory? (E(E(x)) = x)
    # This should be true if our cipher is Enigma-like
    print("\n=== Checking involution property ===")
    print("(Decryption should equal encryption)")

    # Look at the complete permutations we built
    by_state = defaultdict(dict)

    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start, y_pos, z_pos = idx('O'), idx('J'), idx('B')

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, y_pos, z_pos))
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]
        by_state[key][pt_inner] = ct_inner

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                key = (order, (r1_pos, idx(setting[1]), idx(setting[2])))
                pt_inner = pb[idx(msg[pos])]
                ct_inner = pb[idx(ct[pos])]
                by_state[key][pt_inner] = ct_inner

    # Check involution for complete permutations
    invol_violations = 0
    invol_ok = 0

    for key, perm_dict in by_state.items():
        for pt, ct in perm_dict.items():
            if ct in perm_dict:
                if perm_dict[ct] == pt:
                    invol_ok += 1
                else:
                    invol_violations += 1
            # If ct not in perm_dict, we don't have data to check

    print(f"Involution checks: {invol_ok} OK, {invol_violations} violations")

    # Count complete permutations
    complete = 0
    for key, perm_dict in by_state.items():
        to_add = {v: k for k, v in perm_dict.items() if v not in perm_dict}
        perm_dict.update(to_add)
        if len(perm_dict) == 26:
            complete += 1

            # Verify involution
            perm = [perm_dict[i] for i in range(N)]
            is_invol = all(perm[perm[i]] == i for i in range(N))

            # Count fixed points
            fixed = [i for i in range(N) if perm[i] == i]

            if len(fixed) != 2:
                print(f"  {key}: fixed points = {len(fixed)} (expected 2)")

    print(f"\nComplete permutations: {complete}")

    # Distribution of rotor orders
    print("\n=== Rotor order distribution ===")
    order_count = Counter()
    for day in days:
        order_count[tuple(day['rotor_order'])] += 1
    for order, count in order_count.most_common():
        print(f"  {order}: {count} days")

    # Analyze by first rotor
    print("\n=== Groups by first rotor (inner state) ===")
    groups = defaultdict(list)
    for key, perm_dict in by_state.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append(r1)

    for (order, r2, r3), r1_list in sorted(groups.items()):
        first_rotor = order[0]
        print(f"  {order}, R2@{chr_idx(r2)}, R3@{chr_idx(r3)}: {len(r1_list)} positions, first={first_rotor}")

if __name__ == "__main__":
    main()
