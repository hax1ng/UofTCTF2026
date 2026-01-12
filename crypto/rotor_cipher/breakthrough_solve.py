#!/usr/bin/env python3
"""
Breakthrough solver for the Enigma-like rotor cipher.

Key mathematical insight:
========================
At each rotor state, the machine computes:
    M(x) = R1^(-1) @ R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2 @ R1 @ x

where Ri denotes the rotor permutation at current position.

For consecutive first rotor positions p and p+1 (same R2, R3, Ref):
    M_{p+1} = D @ M_p @ D^(-1)

where D = R1(p) @ R1(p+1)^(-1) is determined solely by R1's wiring.

This is because:
    R1(p+1)(x) = (rotor[(x + p+1) % 26] - (p+1)) % 26
    R1(p)(x)   = (rotor[(x + p) % 26] - p) % 26

So D(x) = R1(p)(R1(p+1)^(-1)(x))

The key constraint: D is a CYCLIC SHIFT!
    D(x) = (x + 1) mod 26

This is because advancing the rotor by 1 step shifts everything cyclically.

So: M_{p+1} = Shift @ M_p @ Shift^(-1)

We can verify this property and use it to constrain solutions.
"""

import string
import numpy as np
from collections import defaultdict
import re
from itertools import permutations, product
import random
from typing import List, Tuple, Dict, Optional, Set

ALPHA = string.ascii_uppercase
N = 26

def idx(c: str) -> int:
    return ord(c) - ord('A')

def chr_idx(i: int) -> str:
    return chr(ord('A') + i)

def parse_log(filename: str):
    """Parse the rotor cipher log file."""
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

def compute_inverse(perm: List[int]) -> List[int]:
    """Compute inverse of a permutation."""
    inv = [0] * N
    for i, p in enumerate(perm):
        inv[p] = i
    return inv

def compose(p1: List[int], p2: List[int]) -> List[int]:
    """Compose two permutations: result(x) = p1(p2(x))"""
    return [p1[p2[i]] for i in range(N)]

def conjugate(perm: List[int], by: List[int]) -> List[int]:
    """Compute by @ perm @ by^(-1)"""
    by_inv = compute_inverse(by)
    return compose(by, compose(perm, by_inv))

def build_complete_permutations(days, sample_pt, sample_ct) -> Dict:
    """
    Build complete permutations from all available data.
    Key: (rotor_order, (r1_pos, r2_pos, r3_pos))
    Value: permutation as list of 26 integers
    """
    by_state = defaultdict(dict)

    # Sample data: order [X,Y,Z], setting [O,J,B], plugboard known
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_start = idx('O')  # 14
    y_pos = idx('J')    # 9
    z_pos = idx('B')    # 1

    for i in range(len(sample_pt)):
        x_pos = (x_start + 1 + i) % N  # First position is 15 (O + 1)
        key = (('X', 'Y', 'Z'), (x_pos, y_pos, z_pos))
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]
        by_state[key][pt_inner] = ct_inner

    # Daily data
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

    # Complete involutions and filter to complete permutations
    complete = {}
    for key, partial in by_state.items():
        # Add inverse mappings (since these are involutions)
        to_add = {}
        for k, v in list(partial.items()):
            if v not in partial:
                to_add[v] = k
            elif partial[v] != k:
                print(f"Warning: not an involution at {key}")
        partial.update(to_add)

        if len(partial) == 26:
            perm = [partial[i] for i in range(N)]
            complete[key] = perm

    return complete

def group_by_inner_state(complete_perms: Dict) -> Dict:
    """
    Group permutations by (order, r2_pos, r3_pos) - i.e., same inner machinery.
    Returns: dict mapping (order, r2, r3) -> list of (r1_pos, permutation)
    """
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1_pos, r2_pos, r3_pos) = key
        group_key = (order, r2_pos, r3_pos)
        groups[group_key].append((r1_pos, perm))

    # Sort each group by r1_pos
    for k in groups:
        groups[k].sort(key=lambda x: x[0])

    return groups

def analyze_conjugacy(groups: Dict):
    """
    Analyze the conjugacy relationships between consecutive permutations.

    If M_{p+1} = D @ M_p @ D^{-1}, then D should be the cyclic shift by 1.
    """
    shift = [(i + 1) % N for i in range(N)]
    shift_inv = [(i - 1) % N for i in range(N)]

    print("=== Conjugacy Analysis ===")

    for group_key, group_data in groups.items():
        order, r2, r3 = group_key
        if len(group_data) < 2:
            continue

        print(f"\nGroup: {order}, R2@{chr_idx(r2)}, R3@{chr_idx(r3)}")
        print(f"  Positions: {[chr_idx(d[0]) for d in group_data]}")

        # Check consecutive pairs
        for i in range(len(group_data) - 1):
            r1_pos_a, perm_a = group_data[i]
            r1_pos_b, perm_b = group_data[i + 1]

            if (r1_pos_b - r1_pos_a) % N == 1:
                # Consecutive positions - check conjugacy by shift
                expected_b = conjugate(perm_a, shift)
                if expected_b == perm_b:
                    print(f"  {chr_idx(r1_pos_a)} -> {chr_idx(r1_pos_b)}: SHIFT CONJUGATE OK!")
                else:
                    # Find the actual conjugator
                    print(f"  {chr_idx(r1_pos_a)} -> {chr_idx(r1_pos_b)}: Not shift-conjugate")
                    # This tells us something about the rotor structure

def rotor_at_pos(rotor: List[int], p: int, x: int) -> int:
    """Forward pass through rotor at position p: R(p)(x)"""
    entry = (x + p) % N
    return (rotor[entry] - p) % N

def rotor_inv_at_pos(rotor: List[int], rotor_inv: List[int], p: int, x: int) -> int:
    """Backward pass through rotor at position p: R(p)^(-1)(x)"""
    entry = (x + p) % N
    return (rotor_inv[entry] - p) % N

def encrypt_inner(x: int, rotors: Dict, rotor_invs: Dict, ref: List[int],
                  order: Tuple, positions: Tuple) -> int:
    """
    Encrypt a single letter after plugboard.
    """
    y = x

    # Forward through rotors
    for i, name in enumerate(order):
        y = rotor_at_pos(rotors[name], positions[i], y)

    # Reflector
    y = ref[y]

    # Backward through rotors
    for i in range(len(order) - 1, -1, -1):
        name = order[i]
        y = rotor_inv_at_pos(rotors[name], rotor_invs[name], positions[i], y)

    return y

def verify_solution(RX, RY, RZ, Ref, complete_perms):
    """
    Verify a candidate solution against all complete permutations.
    Returns number of matching permutations.
    """
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    rotor_invs = {name: compute_inverse(r) for name, r in rotors.items()}

    matches = 0
    for key, expected_perm in complete_perms.items():
        order, positions = key

        # Compute actual permutation
        actual_perm = [encrypt_inner(x, rotors, rotor_invs, Ref, order, positions)
                       for x in range(N)]

        if actual_perm == expected_perm:
            matches += 1

    return matches

def find_fixed_points(perm: List[int]) -> List[int]:
    """Find fixed points of a permutation."""
    return [i for i in range(N) if perm[i] == i]

def analyze_inner_permutations(complete_perms):
    """
    Analyze the structure of the inner permutations.
    Since M = R1^{-1} @ Inner @ R1, and we can observe M at different R1 positions,
    we can derive constraints on R1 and Inner.
    """
    print("\n=== Inner Permutation Analysis ===")

    for key, perm in list(complete_perms.items())[:5]:
        order, positions = key
        fixed = find_fixed_points(perm)
        print(f"{order}, pos={tuple(chr_idx(p) for p in positions)}: fixed points = {[chr_idx(f) for f in fixed]}")

def solve_by_differential_constraint(groups, complete_perms):
    """
    Use the differential constraint M_{p+1} = Shift @ M_p @ Shift^{-1}.

    For a group with positions [p, p+1, p+2, ...], we have:
    M_{p+1} = Shift @ M_p @ Shift^{-1}

    This constrains the form of M_p (and hence the inner machinery).

    Actually, this SHOULD be true if our rotor model is correct.
    If it's NOT true, we learn something about the actual rotor structure.
    """
    shift = [(i + 1) % N for i in range(N)]

    print("\n=== Differential Constraint Analysis ===")

    consistent_groups = []
    inconsistent_groups = []

    for group_key, group_data in groups.items():
        if len(group_data) < 2:
            continue

        order, r2, r3 = group_key
        group_data.sort(key=lambda x: x[0])

        # Check all consecutive pairs
        all_consistent = True
        for i in range(len(group_data) - 1):
            r1_pos_a, perm_a = group_data[i]
            r1_pos_b, perm_b = group_data[i + 1]

            if (r1_pos_b - r1_pos_a) % N == 1:
                expected_b = conjugate(perm_a, shift)
                if expected_b != perm_b:
                    all_consistent = False
                    break

        if all_consistent and len(group_data) >= 2:
            consistent_groups.append((group_key, group_data))
        else:
            inconsistent_groups.append((group_key, group_data))

    print(f"Consistent groups: {len(consistent_groups)}")
    print(f"Inconsistent groups: {len(inconsistent_groups)}")

    return consistent_groups, inconsistent_groups

def extract_inner_from_group(group_data, rotor: List[int]):
    """
    Given a group of permutations M at different R1 positions (but same inner),
    and a candidate rotor R1, extract the inner permutation.

    M(x) = R1^{-1}(Inner(R1(x)))
    So: Inner(R1(x)) = R1(M(x))
    Thus: Inner = R1 @ M @ R1^{-1}

    If the rotor is correct, this should be consistent across all positions.
    """
    rotor_inv = compute_inverse(rotor)

    # Use first permutation to compute Inner
    r1_pos, perm = group_data[0]

    # Compute R1(r1_pos) as a full permutation
    R1_perm = [rotor_at_pos(rotor, r1_pos, x) for x in range(N)]
    R1_perm_inv = compute_inverse(R1_perm)

    # Inner = R1_perm @ perm @ R1_perm_inv
    Inner = compose(R1_perm, compose(perm, R1_perm_inv))

    # Verify with other positions
    for r1_pos2, perm2 in group_data[1:]:
        R1_perm2 = [rotor_at_pos(rotor, r1_pos2, x) for x in range(N)]
        R1_perm2_inv = compute_inverse(R1_perm2)

        # Expected perm2 = R1_perm2_inv @ Inner @ R1_perm2
        expected = compose(R1_perm2_inv, compose(Inner, R1_perm2))

        if expected != perm2:
            return None  # Inconsistent

    return Inner

def search_rotor_from_groups(groups, rotor_name: str, num_trials: int = 1000000):
    """
    Search for a rotor wiring by checking consistency with group constraints.
    """
    # Get groups where this rotor is in first position
    relevant_groups = [(k, v) for k, v in groups.items()
                       if k[0][0] == rotor_name and len(v) >= 3]

    if not relevant_groups:
        print(f"No useful groups for rotor {rotor_name}")
        return None

    print(f"\nSearching for rotor {rotor_name} using {len(relevant_groups)} groups")

    best_rotor = None
    best_score = 0

    for trial in range(num_trials):
        # Generate random rotor
        rotor = list(range(N))
        random.shuffle(rotor)

        # Check consistency with each group
        score = 0
        for group_key, group_data in relevant_groups:
            inner = extract_inner_from_group(group_data, rotor)
            if inner is not None:
                score += 1

        if score > best_score:
            best_score = score
            best_rotor = rotor[:]
            print(f"  Trial {trial}: score {score}/{len(relevant_groups)}")

        if score == len(relevant_groups):
            print(f"  Found fully consistent rotor at trial {trial}!")
            return rotor

    return best_rotor

def constraint_based_search(complete_perms, groups):
    """
    Main solver using constraint propagation.

    Strategy:
    1. For each rotor, find groups where it's the first rotor
    2. Use group consistency to narrow down rotor candidates
    3. Once a rotor is found, use it to simplify constraints for others
    """
    print("\n=== Constraint-Based Search ===")

    results = {}

    for rotor_name in ['X', 'Y', 'Z']:
        print(f"\n--- Searching for rotor {rotor_name} ---")
        rotor = search_rotor_from_groups(groups, rotor_name, num_trials=100000)
        if rotor:
            results[rotor_name] = rotor
            print(f"Best {rotor_name}: {''.join(chr_idx(r) for r in rotor)}")

    return results

def solve_reflector_from_inner(inner_perms: List[List[int]]):
    """
    Given multiple inner permutations (from different R2, R3 positions),
    try to solve for the reflector.

    Inner = R2^{-1} @ R3^{-1} @ Ref @ R3 @ R2

    This is complex, but we can note that Inner is an involution with 2 fixed points.
    """
    print("\n=== Reflector Analysis ===")

    for i, inner in enumerate(inner_perms[:5]):
        fixed = find_fixed_points(inner)
        print(f"Inner {i}: fixed points = {[chr_idx(f) for f in fixed]}")

def brute_force_small_space(complete_perms, groups):
    """
    If the search space is small enough, try brute force with pruning.

    Key insight: We can use the complete permutations to heavily constrain
    the search space.
    """
    print("\n=== Optimized Search ===")

    # Use simulated annealing with smart mutations
    # Initialize with identity rotors
    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))

    # Initialize reflector with 2 fixed points (let's guess A and B)
    Ref = list(range(N))
    for i in range(2, N, 2):
        Ref[i], Ref[i+1] = Ref[i+1], Ref[i]

    def count_matches(RX, RY, RZ, Ref):
        return verify_solution(RX, RY, RZ, Ref, complete_perms)

    current_score = count_matches(RX, RY, RZ, Ref)
    best_score = current_score
    best_solution = (RX[:], RY[:], RZ[:], Ref[:])

    temperature = 10.0
    cooling_rate = 0.99999

    for iteration in range(500000):
        # Make a random change
        which = random.randint(0, 3)

        if which == 0:
            new = RX[:]
            i, j = random.sample(range(N), 2)
            new[i], new[j] = new[j], new[i]
            new_score = count_matches(new, RY, RZ, Ref)
            if new_score > current_score or random.random() < np.exp((new_score - current_score) / temperature):
                RX = new
                current_score = new_score
        elif which == 1:
            new = RY[:]
            i, j = random.sample(range(N), 2)
            new[i], new[j] = new[j], new[i]
            new_score = count_matches(RX, new, RZ, Ref)
            if new_score > current_score or random.random() < np.exp((new_score - current_score) / temperature):
                RY = new
                current_score = new_score
        elif which == 2:
            new = RZ[:]
            i, j = random.sample(range(N), 2)
            new[i], new[j] = new[j], new[i]
            new_score = count_matches(RX, RY, new, Ref)
            if new_score > current_score or random.random() < np.exp((new_score - current_score) / temperature):
                RZ = new
                current_score = new_score
        else:
            # Mutate reflector while maintaining 2 fixed points
            new = Ref[:]
            # Pick a non-fixed point and its pair
            non_fixed = [i for i in range(N) if new[i] != i]
            if len(non_fixed) >= 4:
                i1 = random.choice(non_fixed)
                j1 = new[i1]
                remaining = [i for i in non_fixed if i != i1 and i != j1]
                i2 = random.choice(remaining)
                j2 = new[i2]
                # Swap pairs: (i1, j1), (i2, j2) -> (i1, i2), (j1, j2)
                new[i1], new[i2] = i2, i1
                new[j1], new[j2] = j2, j1
                new_score = count_matches(RX, RY, RZ, new)
                if new_score > current_score or random.random() < np.exp((new_score - current_score) / temperature):
                    Ref = new
                    current_score = new_score

        if current_score > best_score:
            best_score = current_score
            best_solution = (RX[:], RY[:], RZ[:], Ref[:])
            print(f"Iteration {iteration}: score {current_score}/{len(complete_perms)}, temp={temperature:.4f}")

        if current_score == len(complete_perms):
            print(f"SOLUTION FOUND at iteration {iteration}!")
            break

        temperature *= cooling_rate

        if iteration % 50000 == 0:
            print(f"Iteration {iteration}: current={current_score}, best={best_score}, temp={temperature:.6f}")

    return best_solution, best_score

def format_flag(RX, RY, RZ, Ref):
    """Format the flag according to the challenge specification."""
    x_rotor = "".join(chr_idx(i) for i in RX)
    y_rotor = "".join(chr_idx(i) for i in RY)
    z_rotor = "".join(chr_idx(i) for i in RZ)

    # Reflector pairs in canonical form
    ref_pairs = []
    seen = set()
    for i in range(N):
        if i not in seen and Ref[i] != i:
            j = Ref[i]
            pair = (chr_idx(min(i, j)), chr_idx(max(i, j)))
            ref_pairs.append(pair)
            seen.add(i)
            seen.add(j)
    ref_pairs.sort()

    # Fixed points (for display)
    fixed = [chr_idx(i) for i in range(N) if Ref[i] == i]

    ref_str = "_".join("".join(p) for p in ref_pairs)
    return f"uoftctf{{{x_rotor}_{y_rotor}_{z_rotor}_{ref_str}}}"

def main():
    print("=== Loading Data ===")
    days, sample_pt, sample_ct = parse_log('/home/kali/Downloads/UofTCTF2026/crypto/rotor_cipher/rotor_cipher.log')
    print(f"Loaded {len(days)} days of messages")
    print(f"Sample: {sample_pt[:20]}... -> {sample_ct[:20]}...")

    print("\n=== Building Complete Permutations ===")
    complete_perms = build_complete_permutations(days, sample_pt, sample_ct)
    print(f"Found {len(complete_perms)} complete permutations")

    print("\n=== Grouping by Inner State ===")
    groups = group_by_inner_state(complete_perms)
    print(f"Found {len(groups)} groups")

    for group_key, group_data in list(groups.items())[:10]:
        order, r2, r3 = group_key
        positions = sorted([d[0] for d in group_data])
        print(f"  {order}, R2@{chr_idx(r2)}, R3@{chr_idx(r3)}: {len(group_data)} perms")

    # Analyze inner permutation structure
    analyze_inner_permutations(complete_perms)

    # Analyze conjugacy relationships
    analyze_conjugacy(groups)

    # Try differential constraint analysis
    consistent, inconsistent = solve_by_differential_constraint(groups, complete_perms)

    print("\n=== Starting Optimized Search ===")
    solution, score = brute_force_small_space(complete_perms, groups)

    if score == len(complete_perms):
        RX, RY, RZ, Ref = solution
        print("\n" + "="*50)
        print("SOLUTION FOUND!")
        print("="*50)
        print(f"RX: {''.join(chr_idx(i) for i in RX)}")
        print(f"RY: {''.join(chr_idx(i) for i in RY)}")
        print(f"RZ: {''.join(chr_idx(i) for i in RZ)}")

        # Fixed points
        fixed = [chr_idx(i) for i in range(N) if Ref[i] == i]
        print(f"Reflector fixed points: {fixed}")

        # Pairs
        pairs = []
        seen = set()
        for i in range(N):
            if i not in seen and Ref[i] != i:
                j = Ref[i]
                pairs.append((chr_idx(min(i, j)), chr_idx(max(i, j))))
                seen.add(i)
                seen.add(j)
        pairs.sort()
        print(f"Reflector pairs: {pairs}")

        flag = format_flag(RX, RY, RZ, Ref)
        print(f"\nFLAG: {flag}")
    else:
        print(f"\nBest score: {score}/{len(complete_perms)}")
        RX, RY, RZ, Ref = solution
        print(f"Best RX: {''.join(chr_idx(i) for i in RX)}")
        print(f"Best RY: {''.join(chr_idx(i) for i in RY)}")
        print(f"Best RZ: {''.join(chr_idx(i) for i in RZ)}")

if __name__ == "__main__":
    main()
