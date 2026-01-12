#!/usr/bin/env python3
"""
Permutation-based solver exploiting the complete permutation data.

KEY INSIGHT:
===========
We have 57 complete permutations - each is a full 26-letter bijection.
Each permutation M at state (order, p1, p2, p3) satisfies:

    M(x) = R1_inv(p1) @ R2_inv(p2) @ R3_inv(p3) @ Ref @ R3(p3) @ R2(p2) @ R1(p1) @ x

where Ri(p) is the rotor permutation at position p.

For a fixed inner state (same p2, p3), varying p1 gives us:
    M_{p1}(x) = R1_inv(p1) @ Inner @ R1(p1) @ x

So: M_{p1+1} = R1_inv(p1+1) @ Inner @ R1(p1+1)

The key relationship:
    D = R1(p1) @ R1_inv(p1+1) = "shift by 1 in rotor space"

Actually, let's think more carefully:
    R1(p)(x) = (R1_wiring[(x + p) % N] - p) % N

The "conjugator" from M_p to M_{p+1} is:
    M_{p+1} = C @ M_p @ C^{-1}

where C should be related to the rotor stepping.

NEW APPROACH:
============
Use cycle structure of permutations. The 57 permutations are all involutions
with exactly 2 fixed points (24 transpositions).

For involutions, the cycle type (2^12, 1^2) is fixed.
The action of conjugation by R1 permutes the cycles.

If we can identify which cycles of M_p become which cycles of M_{p+1},
we can deduce R1's action!
"""

import string
import re
from collections import defaultdict
from itertools import permutations, product
import random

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
                    day_num = int(match.group(1))
                    rotor_order = [match.group(2), match.group(3), match.group(4)]
                    pb_str = match.group(5)
                    setting = [match.group(6), match.group(7), match.group(8)]
                    plugboard = list(re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str))

                    current_day = {
                        'day': day_num,
                        'rotor_order': rotor_order,
                        'plugboard': plugboard,
                        'setting': setting,
                        'messages': []
                    }
                    days.append(current_day)

            elif current_day is not None and 'msg:' in line:
                match = re.match(r"\s*(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
                if match:
                    msg = match.group(2)
                    ct = match.group(3)
                    current_day['messages'].append((msg, ct))

    return days, sample_pt, sample_ct

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm):
        inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def build_complete_permutations(days, sample_pt, sample_ct):
    by_state = defaultdict(dict)

    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start = idx('O')
    y_pos = idx('J')
    z_pos = idx('B')

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, y_pos, z_pos))
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]
        by_state[key][pt_inner] = ct_inner

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        plugboard = day['plugboard']

        pb = list(range(N))
        for a, b in plugboard:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos in range(len(msg)):
                r1_pos = (idx(setting[0]) + 1 + pos) % N
                r2_pos = idx(setting[1])
                r3_pos = idx(setting[2])

                key = (order, (r1_pos, r2_pos, r3_pos))
                pt_inner = pb[idx(msg[pos])]
                ct_inner = pb[idx(ct[pos])]
                by_state[key][pt_inner] = ct_inner

    complete = {}
    for key, partial in by_state.items():
        to_add = {}
        for k, v in list(partial.items()):
            if v not in partial:
                to_add[v] = k
        partial.update(to_add)

        if len(partial) == 26:
            perm = [partial[i] for i in range(N)]
            complete[key] = perm

    return complete

def get_cycles(perm):
    """Get cycle representation of permutation."""
    seen = set()
    cycles = []
    for i in range(N):
        if i in seen:
            continue
        cycle = []
        j = i
        while j not in seen:
            seen.add(j)
            cycle.append(j)
            j = perm[j]
        if len(cycle) > 0:
            cycles.append(tuple(cycle))
    return cycles

def get_transpositions(perm):
    """Get transposition pairs from an involution."""
    pairs = []
    fixed = []
    seen = set()
    for i in range(N):
        if i in seen:
            continue
        j = perm[i]
        if i == j:
            fixed.append(i)
        else:
            pairs.append((min(i, j), max(i, j)))
            seen.add(j)
        seen.add(i)
    return pairs, fixed

def rotor_at_pos(rotor, p, x):
    entry = (x + p) % N
    return (rotor[entry] - p) % N

def rotor_inv_at_pos(rotor, rotor_inv, p, x):
    entry = (x + p) % N
    return (rotor_inv[entry] - p) % N

def get_R1_perm(rotor, p):
    """Get full permutation for R1 at position p."""
    return [rotor_at_pos(rotor, p, x) for x in range(N)]

def check_inner_consistency(rotor, group_data):
    """Check if rotor is consistent with a group (same inner)."""
    if len(group_data) < 2:
        return True

    # Extract Inner from first permutation
    r1_pos0, perm0 = group_data[0]
    R1_0 = get_R1_perm(rotor, r1_pos0)
    R1_0_inv = compute_inverse(R1_0)

    # Inner = R1_0 @ perm0 @ R1_0_inv
    inner = compose(R1_0, compose(perm0, R1_0_inv))

    # Check all others
    for r1_pos, perm in group_data[1:]:
        R1_p = get_R1_perm(rotor, r1_pos)
        R1_p_inv = compute_inverse(R1_p)

        # Expected: perm = R1_p_inv @ inner @ R1_p
        expected = compose(R1_p_inv, compose(inner, R1_p))

        if expected != perm:
            return False

    return True

def encrypt_inner(x, rotors, rotor_invs, ref, order, positions):
    y = x
    for i, name in enumerate(order):
        y = rotor_at_pos(rotors[name], positions[i], y)
    y = ref[y]
    for i in range(len(order) - 1, -1, -1):
        name = order[i]
        y = rotor_inv_at_pos(rotors[name], rotor_invs[name], positions[i], y)
    return y

def verify_solution(RX, RY, RZ, Ref, complete_perms):
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {name: compute_inverse(r) for name, r in rotors.items()}

    matches = 0
    for key, expected_perm in complete_perms.items():
        order, positions = key
        actual_perm = [encrypt_inner(x, rotors, rotor_invs, Ref, order, positions)
                       for x in range(N)]
        if actual_perm == expected_perm:
            matches += 1

    return matches

def group_by_inner_state(complete_perms):
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1_pos, r2_pos, r3_pos) = key
        group_key = (order, r2_pos, r3_pos)
        groups[group_key].append((r1_pos, perm))

    for k in groups:
        groups[k].sort(key=lambda x: x[0])

    return groups

def analyze_fixed_points(complete_perms):
    """
    For each permutation, find fixed points.
    Fixed points of M give info about where R1 maps to Inner's fixed points.
    """
    print("\n=== Fixed Point Analysis ===")

    by_state_fp = {}
    for key, perm in complete_perms.items():
        _, fixed = get_transpositions(perm)
        by_state_fp[key] = set(fixed)

    # Group by inner state
    groups = group_by_inner_state(complete_perms)

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        print(f"\n{order}, R2@{chr_idx(r2)}, R3@{chr_idx(r3)}:")

        inner_fp = None  # We'll deduce these

        for r1_pos, perm in group_data:
            key = (tuple(order), (r1_pos, r2, r3))
            fp = by_state_fp[key]
            print(f"  R1@{chr_idx(r1_pos)}: fixed points of M = {sorted(chr_idx(f) for f in fp)}")

            # The fixed points of M(x) = R1_inv(Inner(R1(x)))
            # satisfy: Inner(R1(fixed)) = R1(fixed)
            # So R1(fixed) is a fixed point of Inner

def derive_constraints_from_fixed_points(groups, complete_perms):
    """
    Use fixed point constraints to derive information about rotors.

    For each group (same Inner), at each R1 position p:
    - If M has fixed points {a, b}, then R1(p)(a) and R1(p)(b)
      are the fixed points of Inner

    Since Inner's fixed points don't change within a group,
    we get: R1(p)(a) in {f1, f2} for all p in the group

    This heavily constrains R1!
    """
    print("\n=== Deriving Rotor Constraints from Fixed Points ===")

    # For each rotor position pair (p1, p2) in same group:
    # R1(p1) maps M's fixed points to same set as R1(p2)

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n--- Constraints for Rotor {rotor_name} ---")

        for group_key, group_data in groups.items():
            order, r2, r3 = group_key
            if order[0] != rotor_name:
                continue

            if len(group_data) < 2:
                continue

            print(f"\n  Group {order}, R2@{chr_idx(r2)}, R3@{chr_idx(r3)}:")

            # Collect fixed points at each position
            fps_by_pos = {}
            for r1_pos, perm in group_data:
                _, fixed = get_transpositions(perm)
                fps_by_pos[r1_pos] = set(fixed)
                print(f"    R1@{chr_idx(r1_pos)}: fp(M) = {sorted(chr_idx(f) for f in fixed)}")

            # Constraint: For positions p1, p2 in same group,
            # R1(p1)^{-1}(f_inner) and R1(p2)^{-1}(f_inner) give us the fixed points

            # Actually: R1(p)(fp_M) = fp_Inner
            # So fp_M changes with p, but all map to same fp_Inner

def search_rotor_using_all_data(groups, complete_perms, rotor_name, max_iter=500000):
    """
    Search for rotor using all complete permutation data.

    For each candidate rotor, check consistency across ALL groups
    where this rotor is first.
    """
    print(f"\n=== Searching for Rotor {rotor_name} ===")

    relevant_groups = [(k, v) for k, v in groups.items()
                       if k[0][0] == rotor_name and len(v) >= 2]

    if not relevant_groups:
        print(f"No useful groups for rotor {rotor_name}")
        return None

    print(f"Using {len(relevant_groups)} groups with 2+ permutations")

    best_rotor = None
    best_score = -1

    for iteration in range(max_iter):
        # Generate random rotor
        rotor = list(range(N))
        random.shuffle(rotor)

        # Check consistency with each group
        score = sum(1 for _, gd in relevant_groups if check_inner_consistency(rotor, gd))

        if score > best_score:
            best_score = score
            best_rotor = rotor[:]
            print(f"  Iter {iteration}: score {score}/{len(relevant_groups)}")

            if score == len(relevant_groups):
                print(f"  FOUND at iteration {iteration}!")
                return rotor

    return best_rotor

def genetic_search_rotor(groups, rotor_name, pop_size=100, generations=5000):
    """
    Use genetic algorithm for smarter search.
    """
    print(f"\n=== Genetic Search for Rotor {rotor_name} ===")

    relevant_groups = [(k, v) for k, v in groups.items()
                       if k[0][0] == rotor_name and len(v) >= 2]

    if not relevant_groups:
        return None

    print(f"Using {len(relevant_groups)} groups")

    def fitness(rotor):
        return sum(1 for _, gd in relevant_groups if check_inner_consistency(rotor, gd))

    def mutate(rotor):
        new = rotor[:]
        # Swap 2 random positions
        i, j = random.sample(range(N), 2)
        new[i], new[j] = new[j], new[i]
        return new

    def crossover(r1, r2):
        # Order crossover
        start, end = sorted(random.sample(range(N), 2))
        child = [None] * N
        child[start:end] = r1[start:end]

        pos = end
        for x in r2:
            if x not in child:
                if pos >= N:
                    pos = 0
                while child[pos] is not None:
                    pos = (pos + 1) % N
                child[pos] = x

        return child

    # Initialize population
    population = []
    for _ in range(pop_size):
        rotor = list(range(N))
        random.shuffle(rotor)
        population.append(rotor)

    best_ever = None
    best_fitness = -1

    for gen in range(generations):
        # Evaluate fitness
        scored = [(fitness(r), r) for r in population]
        scored.sort(reverse=True, key=lambda x: x[0])

        if scored[0][0] > best_fitness:
            best_fitness = scored[0][0]
            best_ever = scored[0][1][:]
            print(f"  Gen {gen}: best fitness = {best_fitness}/{len(relevant_groups)}")

            if best_fitness == len(relevant_groups):
                return best_ever

        # Selection - keep top half
        survivors = [r for _, r in scored[:pop_size//2]]

        # Create new population
        new_pop = survivors[:]
        while len(new_pop) < pop_size:
            if random.random() < 0.8:
                # Crossover
                p1, p2 = random.sample(survivors, 2)
                child = crossover(p1, p2)
            else:
                # Clone and mutate
                child = mutate(random.choice(survivors))
            new_pop.append(child)

        # Mutate some
        for i in range(len(new_pop)):
            if random.random() < 0.3:
                new_pop[i] = mutate(new_pop[i])

        population = new_pop

    return best_ever

def solve_reflector(RX, RY, RZ, groups, complete_perms):
    """
    Given rotors, derive the reflector.

    For any complete permutation M at (order, p1, p2, p3):
    Ref = R3(p3) @ R2(p2) @ R1(p1) @ M @ R1(p1)^{-1} @ R2(p2)^{-1} @ R3(p3)^{-1}

    All should give the same Ref!
    """
    print("\n=== Solving for Reflector ===")

    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    ref_candidates = defaultdict(int)

    for key, perm in complete_perms.items():
        order, positions = key
        p1, p2, p3 = positions

        R1 = get_R1_perm(rotors[order[0]], p1)
        R2 = get_R1_perm(rotors[order[1]], p2)
        R3 = get_R1_perm(rotors[order[2]], p3)

        R1_inv = compute_inverse(R1)
        R2_inv = compute_inverse(R2)
        R3_inv = compute_inverse(R3)

        # Ref = R3 @ R2 @ R1 @ M @ R1_inv @ R2_inv @ R3_inv
        ref = compose(R3, compose(R2, compose(R1, compose(perm,
              compose(R1_inv, compose(R2_inv, R3_inv))))))

        # Check if it's a valid reflector
        is_invol = all(ref[ref[i]] == i for i in range(N))
        _, fixed = get_transpositions(ref)

        if is_invol and len(fixed) == 2:
            ref_candidates[tuple(ref)] += 1

    if ref_candidates:
        best_ref, count = max(ref_candidates.items(), key=lambda x: x[1])
        print(f"Best reflector appears {count} times out of {len(complete_perms)}")
        return list(best_ref), count
    else:
        print("No valid reflector found")
        return None, 0

def full_solve():
    """Main solving routine."""
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    groups = group_by_inner_state(complete_perms)

    # Analyze structure
    analyze_fixed_points(complete_perms)
    derive_constraints_from_fixed_points(groups, complete_perms)

    # Search for rotors using genetic algorithm
    RX = genetic_search_rotor(groups, 'X', pop_size=200, generations=10000)
    RY = genetic_search_rotor(groups, 'Y', pop_size=200, generations=10000)
    RZ = genetic_search_rotor(groups, 'Z', pop_size=200, generations=10000)

    if RX and RY and RZ:
        print(f"\nRX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

        Ref, count = solve_reflector(RX, RY, RZ, groups, complete_perms)

        if Ref and count == len(complete_perms):
            print("\n=== Verifying ===")
            matches = verify_solution(RX, RY, RZ, Ref, complete_perms)
            print(f"Verified: {matches}/{len(complete_perms)}")

            if matches == len(complete_perms):
                print("\n" + "="*50)
                print("SOLUTION FOUND!")
                print("="*50)

                x_str = ''.join(chr_idx(r) for r in RX)
                y_str = ''.join(chr_idx(r) for r in RY)
                z_str = ''.join(chr_idx(r) for r in RZ)

                pairs = []
                seen = set()
                for i in range(N):
                    if i not in seen and Ref[i] != i:
                        j = Ref[i]
                        pairs.append((chr_idx(min(i,j)), chr_idx(max(i,j))))
                        seen.add(i)
                        seen.add(j)
                pairs.sort()

                fixed = [chr_idx(i) for i in range(N) if Ref[i] == i]
                print(f"Fixed points: {fixed}")
                print(f"Pairs: {pairs}")

                ref_str = "_".join("".join(p) for p in pairs)
                flag = f"uoftctf{{{x_str}_{y_str}_{z_str}_{ref_str}}}"
                print(f"\nFLAG: {flag}")
                return flag

    print("\nSolution not found. Rotors may need more search iterations.")
    return None

if __name__ == "__main__":
    random.seed(12345)
    full_solve()
