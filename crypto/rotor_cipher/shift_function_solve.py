#!/usr/bin/env python3
"""
Solve by extracting the shift function from fixed point constraints.

Key insight: The conjugator D between M_p and M_{p+1} satisfies:
D(x) = (shift((x + p) % 26) - p - 1) % 26

Where shift(v) = R_base[(R_inv[v] + 1) % 26] is the "successor" function.

From fixed points:
- If D(f_p) = f_{p+1}, then shift((f_p + p) % 26) = (f_{p+1} + p + 1) % 26

By accumulating these constraints across multiple pairs, we can recover shift.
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

def get_two_cycles(perm):
    """Get list of 2-cycles: [(a,b), ...] where perm[a]=b and perm[b]=a."""
    cycles = []
    seen = set()
    for i in range(N):
        if i in seen or perm[i] == i:
            continue
        j = perm[i]
        cycles.append((min(i,j), max(i,j)))
        seen.add(i)
        seen.add(j)
    return cycles

def build_rotor_from_shift(shift):
    """Build R_base from shift function. shift[v] = successor of v in R_base."""
    # R_base[i] is the value at position i
    # shift(R_base[i]) = R_base[(i+1)%26]
    # So: R_base[0] = v0 (arbitrary), R_base[1] = shift(v0), R_base[2] = shift^2(v0), etc.

    for v0 in range(N):
        R_base = [None] * N
        R_base[0] = v0
        seen = {v0}
        valid = True

        for i in range(1, N):
            next_val = shift[R_base[i-1]]
            if next_val is None:
                valid = False
                break
            if next_val in seen:
                # Shorter cycle - not valid for a 26-permutation
                valid = False
                break
            R_base[i] = next_val
            seen.add(next_val)

        if valid and len(seen) == N:
            # Verify it cycles back
            if shift[R_base[N-1]] == v0:
                return R_base

    return None

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

def check_group_consistency(rotor, group_data):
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

def extract_shift_constraints(groups, rotor_name):
    """
    Extract constraints on shift function from consecutive position pairs.

    For consecutive positions p, p+1 with fixed points (fp1, fp2) and (fq1, fq2):
    - Either shift((fp1+p)%26) = (fq1+p+1)%26 AND shift((fp2+p)%26) = (fq2+p+1)%26
    - Or     shift((fp1+p)%26) = (fq2+p+1)%26 AND shift((fp2+p)%26) = (fq1+p+1)%26

    Also from 2-cycles: if (a,b) in M_p and (c,d) in M_{p+1}, and this cycle maps,
    then shift((a+p)%26) = (c+p+1)%26 or (d+p+1)%26 (depending on orientation).
    """
    constraints = []

    relevant = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == rotor_name and len(gd) >= 2]

    for gk, gd in relevant:
        sorted_gd = sorted(gd, key=lambda x: x[0])

        for i in range(len(sorted_gd) - 1):
            p, M_p, fixed_p = sorted_gd[i]
            q, M_q, fixed_q = sorted_gd[i + 1]

            if (q - p) % N != 1:
                continue

            # Fixed point constraints
            if len(fixed_p) == 2 and len(fixed_q) == 2:
                fp1, fp2 = fixed_p
                fq1, fq2 = fixed_q

                # Two possibilities for fixed point mapping
                opt1 = [
                    ((fp1 + p) % N, (fq1 + q) % N),
                    ((fp2 + p) % N, (fq2 + q) % N)
                ]
                opt2 = [
                    ((fp1 + p) % N, (fq2 + q) % N),
                    ((fp2 + p) % N, (fq1 + q) % N)
                ]
                constraints.append((opt1, opt2, 'fixed', p, q))

            # 2-cycle constraints
            cycles_p = get_two_cycles(M_p)
            cycles_q = get_two_cycles(M_q)

            # For each pair of cycles, we have matching possibilities
            # But 12! × 2^12 is too many to enumerate directly
            # Just use fixed points for now

    return constraints

def solve_rotor_with_backtrack(constraints, groups, rotor_name):
    """
    Solve for shift function using backtracking on constraint choices.
    """
    print(f"\n=== Solving rotor {rotor_name} with backtracking ===")
    print(f"  {len(constraints)} constraint pairs")

    if not constraints:
        return None

    def is_consistent(shift):
        """Check if partial shift is still valid."""
        # Check that assigned values are distinct
        assigned = [v for v in shift if v is not None]
        return len(assigned) == len(set(assigned))

    def propagate(shift, new_constraints):
        """Apply new constraints and check consistency."""
        shift = shift[:]
        for src, dst in new_constraints:
            if shift[src] is not None and shift[src] != dst:
                return None  # Conflict
            shift[src] = dst
        if not is_consistent(shift):
            return None
        return shift

    def backtrack(shift, idx):
        """Try choices for constraint idx."""
        if idx == len(constraints):
            # All constraints applied, try to build rotor
            if None in shift:
                return None  # Incomplete
            rotor = build_rotor_from_shift(shift)
            if rotor:
                # Verify against all groups
                relevant = {k: [(r1, p) for r1, p, _ in gd]
                           for k, gd in groups.items()
                           if k[0][0] == rotor_name and len(gd) >= 2}
                if all(check_group_consistency(rotor, gd) for gd in relevant.values()):
                    return rotor
            return None

        opt1, opt2, ctype, p, q = constraints[idx]

        # Try option 1
        new_shift = propagate(shift, opt1)
        if new_shift is not None:
            result = backtrack(new_shift, idx + 1)
            if result is not None:
                return result

        # Try option 2
        new_shift = propagate(shift, opt2)
        if new_shift is not None:
            result = backtrack(new_shift, idx + 1)
            if result is not None:
                return result

        return None

    shift = [None] * N
    result = backtrack(shift, 0)

    if result:
        print(f"  FOUND: {''.join(chr_idx(r) for r in result)}")
        return result

    print("  No solution found via backtracking")
    return None

def brute_force_with_partial(groups, rotor_name, known_shift):
    """
    Given partial shift constraints, try to complete it.
    """
    print(f"\n=== Completing partial shift for {rotor_name} ===")

    known_count = sum(1 for v in known_shift if v is not None)
    print(f"  Known: {known_count}/26")

    if known_count == 0:
        return None

    # Build what we know
    used = set(v for v in known_shift if v is not None)
    remaining = [i for i in range(N) if i not in used]
    unknown_pos = [i for i in range(N) if known_shift[i] is None]

    print(f"  Remaining values: {len(remaining)}, Unknown positions: {len(unknown_pos)}")

    if len(unknown_pos) > 12:
        print("  Too many unknowns for brute force")
        return None

    # Try all assignments of remaining values to unknown positions
    from itertools import permutations

    relevant = {k: [(r1, p) for r1, p, _ in gd]
               for k, gd in groups.items()
               if k[0][0] == rotor_name and len(gd) >= 2}

    count = 0
    for perm in permutations(remaining):
        count += 1
        if count % 100000 == 0:
            print(f"  Tried {count}...")

        shift = known_shift[:]
        for i, pos in enumerate(unknown_pos):
            shift[pos] = perm[i]

        rotor = build_rotor_from_shift(shift)
        if rotor is None:
            continue

        if all(check_group_consistency(rotor, gd) for gd in relevant.values()):
            print(f"  FOUND after {count} tries!")
            return rotor

    print(f"  No solution in {count} permutations")
    return None

def solve_rotor_exhaustive(groups, rotor_name):
    """
    Extract all fixed point constraints and solve exhaustively.
    """
    print(f"\n=== Exhaustive solve for rotor {rotor_name} ===")

    relevant = [(gk, gd) for gk, gd in groups.items() if gk[0][0] == rotor_name and len(gd) >= 2]

    if not relevant:
        print("  No relevant groups")
        return None

    # Collect all consecutive pairs
    pairs = []
    for gk, gd in relevant:
        sorted_gd = sorted(gd, key=lambda x: x[0])
        for i in range(len(sorted_gd) - 1):
            p, M_p, fixed_p = sorted_gd[i]
            q, M_q, fixed_q = sorted_gd[i + 1]
            if (q - p) % N == 1 and len(fixed_p) == 2 and len(fixed_q) == 2:
                pairs.append((p, fixed_p, fixed_q))

    print(f"  {len(pairs)} consecutive pairs")

    # For each pair, we have 2 options for fixed point mapping
    # Total: 2^n options where n = len(pairs)

    if len(pairs) > 20:
        print("  Too many pairs for exhaustive search")
        return None

    from itertools import product

    best_shift = None
    best_count = 0

    for choices in product([0, 1], repeat=len(pairs)):
        shift = [None] * N

        valid = True
        for i, (p, (fp1, fp2), (fq1, fq2)) in enumerate(pairs):
            q = (p + 1) % N
            if choices[i] == 0:
                # fp1 -> fq1, fp2 -> fq2
                src1, dst1 = (fp1 + p) % N, (fq1 + q) % N
                src2, dst2 = (fp2 + p) % N, (fq2 + q) % N
            else:
                # fp1 -> fq2, fp2 -> fq1
                src1, dst1 = (fp1 + p) % N, (fq2 + q) % N
                src2, dst2 = (fp2 + p) % N, (fq1 + q) % N

            # Check/apply constraints
            if shift[src1] is not None and shift[src1] != dst1:
                valid = False
                break
            if shift[src2] is not None and shift[src2] != dst2:
                valid = False
                break

            shift[src1] = dst1
            shift[src2] = dst2

        if not valid:
            continue

        # Check consistency (assigned values should be distinct)
        assigned = [v for v in shift if v is not None]
        if len(assigned) != len(set(assigned)):
            continue

        known = sum(1 for v in shift if v is not None)
        if known > best_count:
            best_count = known
            best_shift = shift[:]
            print(f"  Choice {choices}: {known}/26 positions determined")

        # Try to complete if enough is known
        if known >= 14:
            rotor = brute_force_with_partial(groups, rotor_name, shift)
            if rotor:
                return rotor

    if best_shift:
        print(f"  Best partial: {best_count}/26")

    return None

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        fixed = get_fixed_points(perm)
        groups[group_key].append((r1, perm, fixed))

    print(f"Built {len(complete_perms)} complete permutations in {len(groups)} groups")

    rotors = {}

    for rotor_name in ['X', 'Y', 'Z']:
        # Try exhaustive search on fixed point choices
        rotor = solve_rotor_exhaustive(groups, rotor_name)
        if rotor:
            rotors[rotor_name] = rotor
        else:
            # Try backtracking
            constraints = extract_shift_constraints(groups, rotor_name)
            rotor = solve_rotor_with_backtrack(constraints, groups, rotor_name)
            if rotor:
                rotors[rotor_name] = rotor

    if len(rotors) == 3:
        print("\n" + "="*60)
        print("ALL ROTORS FOUND!")
        for name in ['X', 'Y', 'Z']:
            print(f"R{name}: {''.join(chr_idx(r) for r in rotors[name])}")

if __name__ == "__main__":
    main()
