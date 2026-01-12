#!/usr/bin/env python3
"""
Solve using the conjugator relationship between consecutive permutations.

For consecutive positions p and p+1:
M_{p+1} = C^(-1) @ M_p @ C

Where C is uniquely determined by the rotor R and has a specific structure.
By analyzing what C must be from the observed permutations, we can constrain R.
"""

import string
import re
from collections import defaultdict
from itertools import permutations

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

def get_fixed_points(perm):
    return tuple(sorted(i for i in range(N) if perm[i] == i))

def get_cycles(perm):
    """Get 2-cycles of an involution."""
    cycles = []
    seen = set()
    for a in range(N):
        if a not in seen and perm[a] != a:
            cycles.append((a, perm[a]))
            seen.add(a)
            seen.add(perm[a])
    return cycles

def find_all_conjugators(M_p, M_q):
    """
    Find ALL permutations C such that M_q = C^(-1) @ M_p @ C.

    For involutions, C must map:
    - fixed(M_p) to fixed(M_q) (bijectively)
    - each 2-cycle of M_p to a 2-cycle of M_q

    Returns a list of all valid conjugators (may be very large!).
    """
    fixed_p = [i for i in range(N) if M_p[i] == i]
    fixed_q = [i for i in range(N) if M_q[i] == i]
    cycles_p = get_cycles(M_p)
    cycles_q = get_cycles(M_q)

    if len(fixed_p) != len(fixed_q) or len(cycles_p) != len(cycles_q):
        return []  # Different cycle structure

    # Try both fixed point mappings
    results = []

    for fp_perm in permutations(range(len(fixed_p))):
        # Map fixed_p[i] to fixed_q[fp_perm[i]]
        # Then map cycles

        # Build partial C from fixed points
        C_partial = {}
        for i, j in enumerate(fp_perm):
            C_partial[fixed_p[i]] = fixed_q[j]

        # For cycles, we need to match each (a, M_p[a]) to some (c, M_q[c])
        # C[a] and C[M_p[a]] must satisfy: M_q[C[a]] = C[M_p[a]]
        # Since (c, M_q[c]) is a 2-cycle, C[a] = c or C[a] = M_q[c]

        # Try all permutations of cycle matching (12! is huge, so limit)
        # For now, just try a few random matchings

        if len(cycles_p) == 12:
            # Too many to enumerate, try some samples
            import random
            for _ in range(1000):
                cycle_perm = list(range(12))
                random.shuffle(cycle_perm)
                orientations = [random.choice([0, 1]) for _ in range(12)]

                C = dict(C_partial)
                valid = True

                for i, (a, b) in enumerate(cycles_p):
                    j = cycle_perm[i]
                    c, d = cycles_q[j]

                    if orientations[i] == 0:
                        C[a] = c
                        C[b] = d
                    else:
                        C[a] = d
                        C[b] = c

                # Verify C is a valid conjugator
                C_list = [C[i] for i in range(N)]
                C_inv = compute_inverse(C_list)

                # Check: M_q = C^(-1) @ M_p @ C
                expected = compose(C_inv, compose(M_p, C_list))
                if expected == M_q:
                    results.append(C_list)

    return results

def extract_rotor_constraints(C, p):
    """
    Given conjugator C at position p, extract constraints on R_base.

    C(x) = (R_base[(R_inv[(x + p) % 26] + 1) % 26] - p - 1) % 26

    This means:
    C(x) + p + 1 ≡ R_base[(R_inv[(x + p) % 26] + 1) % 26] (mod 26)

    Let a = (x + p) % 26. Then R_inv[a] is the position of value a in R_base.
    R_base[R_inv[a] + 1] = C(x) + p + 1 = C((a - p) % 26) + p + 1

    In other words, the value at position (R_inv[a] + 1) is C((a - p) % 26) + p + 1.

    This gives us constraints on the "successor" in R_base:
    If value a is at position k, then value (C((a-p)%26) + p + 1) % 26 is at position (k+1) % 26.

    i.e., in R_base: (C((a-p)%26) + p + 1) % 26 follows a.
    """
    # For each value a in 0..25:
    # successor[a] = (C[(a - p) % 26] + p + 1) % 26
    successor = {}
    for a in range(N):
        x = (a - p) % N
        succ = (C[x] + p + 1) % N
        successor[a] = succ

    return successor

def build_rotor_from_successors(successor):
    """
    Build R_base from successor constraints.
    successor[a] = b means b follows a in R_base.

    If this forms a single cycle of length 26, we can extract R_base.
    """
    # Check if successor is a valid permutation
    values = list(successor.values())
    if len(set(values)) != len(values):
        return None  # Not a bijection

    # Find cycle starting from 0
    cycle = [0]
    seen = {0}
    current = successor[0]

    while current not in seen:
        cycle.append(current)
        seen.add(current)
        current = successor[current]

    if len(cycle) == N and current == 0:
        # R_base[i] = cycle[i] for positions 0, 1, ..., 25
        return cycle

    return None

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

def check_rotor_against_groups(rotor, groups, rotor_name):
    """Check if rotor is consistent with all groups."""
    relevant = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}

    for gk, gd in relevant.items():
        # Check consistency within group
        r1_pos0, perm0, _ = gd[0]
        R1_perm = rotor_forward_perm(rotor, r1_pos0)
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

        for r1_pos, perm, _ in gd[1:]:
            R1_p = rotor_forward_perm(rotor, r1_pos)
            R1_p_inv = compute_inverse(R1_p)
            expected = compose(R1_p_inv, compose(Inner, R1_p))
            if expected != perm:
                return False

    return True

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    print(f"Built {len(complete_perms)} complete permutations in {len(groups)} groups")

    # For each rotor, find consecutive pairs and extract constraints
    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n=== Analyzing rotor {rotor_name} ===")

        relevant = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}

        all_successor_constraints = []

        for gk, gd in relevant.items():
            order, r2, r3 = gk
            sorted_gd = sorted(gd, key=lambda x: x[0])

            print(f"\n  Group {order} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")

            for i in range(len(sorted_gd) - 1):
                p, M_p, _ = sorted_gd[i]
                q, M_q, _ = sorted_gd[i + 1]

                if (q - p) % N != 1:
                    continue

                print(f"    Pair p={chr_idx(p)}, q={chr_idx(q)}")

                # Find conjugators
                conjugators = find_all_conjugators(M_p, M_q)
                print(f"      Found {len(conjugators)} valid conjugators")

                if conjugators:
                    # Extract successor constraints from each
                    for C in conjugators[:10]:  # Limit to first 10
                        succ = extract_rotor_constraints(C, p)

                        # Try to build rotor
                        rotor = build_rotor_from_successors(succ)
                        if rotor:
                            print(f"      Potential rotor: {''.join(chr_idx(r) for r in rotor)}")

                            # Verify against all groups
                            if check_rotor_against_groups(rotor, groups, rotor_name):
                                print(f"      *** VERIFIED ROTOR {rotor_name}! ***")
                            else:
                                print(f"      Failed full verification")

if __name__ == "__main__":
    main()
