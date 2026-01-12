#!/usr/bin/env python3
"""
Verify our data extraction and completion method.
"""

import string
import re
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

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

def check_involution(perm):
    """Check if permutation is an involution."""
    for i in range(N):
        if perm[perm[i]] != i:
            return False
    return True

def analyze_data():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')

    print("=== Data Summary ===")
    print(f"Sample plaintext:  {sample_pt}")
    print(f"Sample ciphertext: {sample_ct}")
    print(f"Sample length: {len(sample_pt)}")
    print(f"Number of days: {len(days)}")

    total_messages = sum(len(d['messages']) for d in days)
    print(f"Total messages: {total_messages}")

    # Count unique message lengths
    lengths = defaultdict(int)
    for d in days:
        for msg, ct in d['messages']:
            lengths[len(msg)] += 1
    print(f"Message lengths: {dict(lengths)}")

    print("\n=== Building Partial Permutations ===")

    by_state = defaultdict(dict)
    conflicts = []

    # Sample data
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]

        if pt_inner in by_state[key] and by_state[key][pt_inner] != ct_inner:
            conflicts.append(('sample', i, key, pt_inner, by_state[key][pt_inner], ct_inner))
        by_state[key][pt_inner] = ct_inner

    # Day data
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg_idx, (msg, ct) in enumerate(day['messages']):
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                key = (order, (r1_pos, idx(setting[1]), idx(setting[2])))
                pt_inner = pb[idx(msg[pos])]
                ct_inner = pb[idx(ct[pos])]

                if pt_inner in by_state[key] and by_state[key][pt_inner] != ct_inner:
                    conflicts.append(('day', day['day'], msg_idx, pos, key, pt_inner,
                                     by_state[key][pt_inner], ct_inner))
                by_state[key][pt_inner] = ct_inner

    print(f"\nTotal unique (order, positions) states: {len(by_state)}")
    print(f"Conflicts found: {len(conflicts)}")

    if conflicts:
        print("\nFirst 10 conflicts:")
        for c in conflicts[:10]:
            print(f"  {c}")

    # Check completeness
    print("\n=== Checking Completion ===")

    complete_count = 0
    partial_count = 0
    invalid_count = 0

    for key, partial in by_state.items():
        # Try to complete as involution
        to_add = {}
        conflict_in_completion = False

        for pt, ct in list(partial.items()):
            # For involution: if pt -> ct, then ct -> pt
            if ct in partial and partial[ct] != pt:
                conflict_in_completion = True
                break
            if ct not in partial:
                to_add[ct] = pt

        if conflict_in_completion:
            invalid_count += 1
            continue

        # Check to_add doesn't conflict with partial
        for ct, pt in to_add.items():
            if ct in partial and partial[ct] != pt:
                conflict_in_completion = True
                break

        if conflict_in_completion:
            invalid_count += 1
            continue

        partial.update(to_add)

        if len(partial) == 26:
            # Verify it's a valid involution
            perm = [partial[i] for i in range(N)]
            if check_involution(perm):
                complete_count += 1
            else:
                invalid_count += 1
                print(f"  Invalid involution at {key}")
        else:
            partial_count += 1

    print(f"\nComplete valid involutions: {complete_count}")
    print(f"Partial permutations: {partial_count}")
    print(f"Invalid (conflict): {invalid_count}")

    # Analyze the partial permutations
    print("\n=== Partial Permutation Analysis ===")
    sizes = defaultdict(int)
    for key, partial in by_state.items():
        sizes[len(partial)] += 1

    print("Sizes of partial permutations:")
    for size, count in sorted(sizes.items()):
        print(f"  {size}: {count}")

if __name__ == "__main__":
    analyze_data()
