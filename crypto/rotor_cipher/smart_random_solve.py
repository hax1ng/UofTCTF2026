#!/usr/bin/env python3
"""
Smart random search with constraint propagation.

Use the Inner permutation's fixed points to efficiently score candidates.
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

def rotor_forward(rotor_base, x, pos):
    return (rotor_base[(x + pos) % N] - pos) % N

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def check_group_consistency(rotor, group_data):
    """Check if rotor is consistent with all permutations in group."""
    if len(group_data) < 2:
        return True

    # Compute Inner from first permutation
    r1_pos0, perm0, _ = group_data[0]
    R1_perm = [rotor_forward(rotor, x, r1_pos0) for x in range(N)]
    R1_perm_inv = compute_inverse(R1_perm)
    Inner = compose(R1_perm, compose(perm0, R1_perm_inv))

    # Check other positions
    for r1_pos, perm, _ in group_data[1:]:
        R1_p = [rotor_forward(rotor, x, r1_pos) for x in range(N)]
        R1_p_inv = compute_inverse(R1_p)
        expected = compose(R1_p_inv, compose(Inner, R1_p))
        if expected != perm:
            return False

    return True

def score_rotor(rotor, groups, rotor_name):
    """Score how many groups this rotor is consistent with."""
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}
    score = 0
    for gk, gd in relevant_groups.items():
        if check_group_consistency(rotor, gd):
            score += 1
    return score, len(relevant_groups)

def mutate_rotor(rotor):
    """Make a small random change to rotor."""
    new_rotor = rotor[:]
    # Swap two random positions
    i, j = random.sample(range(N), 2)
    new_rotor[i], new_rotor[j] = new_rotor[j], new_rotor[i]
    return new_rotor

def genetic_search(groups, rotor_name, population_size=100, generations=1000):
    """Use genetic algorithm to find rotor."""
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}
    n_groups = len(relevant_groups)

    print(f"\n  Searching for {rotor_name} ({n_groups} groups with 2+ perms)")

    if n_groups == 0:
        return None

    # Initialize population
    population = []
    for _ in range(population_size):
        rotor = list(range(N))
        random.shuffle(rotor)
        population.append(rotor)

    best_rotor = None
    best_score = 0

    for gen in range(generations):
        # Score all individuals
        scored = [(score_rotor(r, groups, rotor_name)[0], r) for r in population]
        scored.sort(reverse=True)

        if scored[0][0] > best_score:
            best_score = scored[0][0]
            best_rotor = scored[0][1][:]
            print(f"  Gen {gen}: best score = {best_score}/{n_groups}")

            if best_score == n_groups:
                print(f"  FOUND PERFECT ROTOR!")
                return best_rotor

        # Selection: keep top half
        survivors = [r for _, r in scored[:population_size // 2]]

        # Breed: create children by crossover
        children = []
        while len(children) < population_size // 2:
            p1, p2 = random.sample(survivors, 2)
            # Simple crossover: order crossover for permutations
            child = order_crossover(p1, p2)
            children.append(child)

        # Mutation
        mutated = []
        for r in survivors + children:
            if random.random() < 0.1:
                r = mutate_rotor(r)
            mutated.append(r)

        population = mutated

        # Also inject some fresh random individuals
        for _ in range(population_size // 10):
            r = list(range(N))
            random.shuffle(r)
            population.append(r)

        population = population[:population_size]

    return best_rotor

def order_crossover(p1, p2):
    """Order crossover for permutations."""
    # Select a substring from p1
    a, b = sorted(random.sample(range(N), 2))
    child = [None] * N
    child[a:b+1] = p1[a:b+1]

    # Fill remaining from p2 in order
    remaining = [x for x in p2 if x not in child[a:b+1]]
    j = 0
    for i in range(N):
        if child[i] is None:
            child[i] = remaining[j]
            j += 1

    return child

def hill_climb(groups, rotor_name, iterations=100000):
    """Simple hill climbing search."""
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}
    n_groups = len(relevant_groups)

    print(f"\n  Hill climbing for {rotor_name} ({n_groups} groups)")

    if n_groups == 0:
        return None

    # Start with random rotor
    current = list(range(N))
    random.shuffle(current)
    current_score = score_rotor(current, groups, rotor_name)[0]

    best = current[:]
    best_score = current_score

    no_improve = 0

    for it in range(iterations):
        # Try a random swap
        candidate = mutate_rotor(current)
        candidate_score = score_rotor(candidate, groups, rotor_name)[0]

        if candidate_score >= current_score:
            current = candidate
            current_score = candidate_score

            if current_score > best_score:
                best = current[:]
                best_score = current_score
                no_improve = 0
                print(f"  Iter {it}: score = {best_score}/{n_groups}")

                if best_score == n_groups:
                    return best
            else:
                no_improve += 1
        else:
            no_improve += 1

        # Random restart if stuck
        if no_improve > 1000:
            current = list(range(N))
            random.shuffle(current)
            current_score = score_rotor(current, groups, rotor_name)[0]
            no_improve = 0

    return best

def parallel_search(groups, rotor_name, timeout_seconds=60):
    """Run multiple searches in parallel (sequentially in this version)."""
    relevant_groups = {k: v for k, v in groups.items() if k[0][0] == rotor_name and len(v) >= 2}
    n_groups = len(relevant_groups)

    print(f"\n{'='*50}")
    print(f"Searching for {rotor_name} ({n_groups} groups)")
    print('='*50)

    start_time = time.time()
    best = None
    best_score = 0

    while time.time() - start_time < timeout_seconds:
        # Random search
        for _ in range(1000):
            rotor = list(range(N))
            random.shuffle(rotor)
            score, total = score_rotor(rotor, groups, rotor_name)
            if score > best_score:
                best = rotor[:]
                best_score = score
                print(f"  Random: {best_score}/{total}")

            if score == total:
                return best

        # Hill climb from best so far
        if best:
            current = best[:]
            for _ in range(1000):
                candidate = mutate_rotor(current)
                score, total = score_rotor(candidate, groups, rotor_name)
                if score >= best_score:
                    current = candidate
                    if score > best_score:
                        best = candidate[:]
                        best_score = score
                        print(f"  Hill climb: {best_score}/{total}")

                    if score == total:
                        return best

    return best

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    complete_perms = build_complete_perms(days, sample_pt, sample_ct)

    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm, get_fixed_points(perm)))

    print(f"Found {len(complete_perms)} complete permutations in {len(groups)} groups")

    # Show group structure
    print("\nGroup structure:")
    for gk, gd in sorted(groups.items()):
        order, r2, r3 = gk
        print(f"  {order[0]},{order[1]},{order[2]} R2={chr_idx(r2)} R3={chr_idx(r3)}: {len(gd)} perms")

    rotors_found = {}

    for rotor_name in ['X', 'Y', 'Z']:
        rotor = parallel_search(groups, rotor_name, timeout_seconds=30)
        if rotor:
            score, total = score_rotor(rotor, groups, rotor_name)
            if score == total:
                print(f"\n*** {rotor_name}: {''.join(chr_idx(r) for r in rotor)} ***")
                rotors_found[rotor_name] = rotor
            else:
                print(f"\n  Best {rotor_name}: {score}/{total}")

    if len(rotors_found) == 3:
        print("\n" + "="*50)
        print("ALL ROTORS FOUND!")
        for name in ['X', 'Y', 'Z']:
            print(f"R{name}: {''.join(chr_idx(r) for r in rotors_found[name])}")

if __name__ == "__main__":
    main()
