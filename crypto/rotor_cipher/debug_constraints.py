#!/usr/bin/env python3
"""
Debug the constraint derivation to find why some groups have 0 valid (F1, F2) options.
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

def get_fixed_points(perm):
    return tuple(sorted(i for i in range(N) if perm[i] == i))

def is_involution(perm):
    return all(perm[perm[i]] == i for i in range(N))

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    print("=== Checking all permutations ===")
    for gk, gd in sorted(groups.items()):
        order, r2, r3 = gk
        print(f"\nGroup {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")

        for r1, perm, fixed in gd:
            is_inv = is_involution(perm)
            print(f"  R1={chr_idx(r1)}: involution={is_inv}, fixed={[chr_idx(f) for f in fixed]}")

            if not is_inv:
                print(f"    ERROR: Not an involution!")
                for i in range(N):
                    if perm[perm[i]] != i:
                        print(f"      {chr_idx(i)} -> {chr_idx(perm[i])} -> {chr_idx(perm[perm[i]])} != {chr_idx(i)}")

    # Focus on a problematic group
    print("\n\n=== Analyzing problematic group: ('X', 'Z', 'Y') R2=X R3=K ===")
    target = (('X', 'Z', 'Y'), idx('X'), idx('K'))

    if target in groups:
        gd = groups[target]
        print(f"Has {len(gd)} permutations")

        # Show fixed points at each position
        print("\nFixed points by position:")
        for r1, perm, fixed in sorted(gd, key=lambda x: x[0]):
            print(f"  R1={chr_idx(r1)}: {[chr_idx(f) for f in fixed]}")

        # Check if fixed point constraint is satisfiable
        print("\nAnalyzing fixed point constraints:")

        # The constraint is: for Inner fixed points F1, F2,
        # R1_base[(f + p) % 26] ∈ {(F1 + p) % 26, (F2 + p) % 26}

        # For each (F1, F2), check if all positions give consistent constraints
        for F1 in range(N):
            for F2 in range(F1+1, N):
                constraints = {}  # (idx) -> set of possible values
                valid = True

                for r1, perm, (f1, f2) in gd:
                    idx1 = (f1 + r1) % N
                    idx2 = (f2 + r1) % N

                    val_F1 = (F1 + r1) % N
                    val_F2 = (F2 + r1) % N

                    # idx1 can be val_F1 or val_F2
                    # idx2 can be val_F2 or val_F1 (the other one)

                    if idx1 not in constraints:
                        constraints[idx1] = {val_F1, val_F2}
                    else:
                        constraints[idx1] &= {val_F1, val_F2}

                    if idx2 not in constraints:
                        constraints[idx2] = {val_F1, val_F2}
                    else:
                        constraints[idx2] &= {val_F1, val_F2}

                    if not constraints[idx1] or not constraints[idx2]:
                        valid = False
                        break

                if valid:
                    # Check if we can assign values consistently
                    # Need to check that idx1 and idx2 can have different values
                    can_assign = True
                    assignment = {}

                    for r1, perm, (f1, f2) in gd:
                        idx1 = (f1 + r1) % N
                        idx2 = (f2 + r1) % N
                        val_F1 = (F1 + r1) % N
                        val_F2 = (F2 + r1) % N

                        # Try to assign
                        if idx1 in assignment:
                            if assignment[idx1] == val_F1:
                                needed_idx2 = val_F2
                            elif assignment[idx1] == val_F2:
                                needed_idx2 = val_F1
                            else:
                                can_assign = False
                                break

                            if idx2 in assignment and assignment[idx2] != needed_idx2:
                                can_assign = False
                                break
                            assignment[idx2] = needed_idx2
                        elif idx2 in assignment:
                            if assignment[idx2] == val_F1:
                                needed_idx1 = val_F2
                            elif assignment[idx2] == val_F2:
                                needed_idx1 = val_F1
                            else:
                                can_assign = False
                                break

                            if idx1 in assignment and assignment[idx1] != needed_idx1:
                                can_assign = False
                                break
                            assignment[idx1] = needed_idx1
                        else:
                            # Both unassigned, try F1->idx1, F2->idx2
                            assignment[idx1] = val_F1
                            assignment[idx2] = val_F2

                    if can_assign and len(set(assignment.values())) == len(assignment):
                        print(f"  Valid: F1={chr_idx(F1)}, F2={chr_idx(F2)}")
                        print(f"    Assignment: {dict((chr_idx(k), chr_idx(v)) for k,v in assignment.items())}")
                        break
        else:
            print("  No valid (F1, F2) found!")

            # Debug: show what constraints look like for a few F1, F2
            print("\n  Debug: checking F1=A, F2=B:")
            F1, F2 = 0, 1
            for r1, perm, (f1, f2) in sorted(gd, key=lambda x: x[0])[:3]:
                idx1 = (f1 + r1) % N
                idx2 = (f2 + r1) % N
                val_F1 = (F1 + r1) % N
                val_F2 = (F2 + r1) % N
                print(f"    R1={chr_idx(r1)}: f=({chr_idx(f1)},{chr_idx(f2)}), idx=({chr_idx(idx1)},{chr_idx(idx2)}), val=({chr_idx(val_F1)},{chr_idx(val_F2)})")

if __name__ == "__main__":
    main()
