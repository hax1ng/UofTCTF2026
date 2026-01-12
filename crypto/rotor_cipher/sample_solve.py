#!/usr/bin/env python3
"""
Focus on sample data which has ALL 26 X positions covered.
This is the most constrained case for rotor X.

For the sample: order=[X,Y,Z], Y@J, Z@B, X varies through all 26 positions.
This means we observe the full effect of X at all positions.

Key insight: At each position p, M_p = R_X(p)^(-1) @ Inner @ R_X(p)
where Inner = R_Y(J)^(-1) @ R_Z(B)^(-1) @ Ref @ R_Z(B) @ R_Y(J) is FIXED.

So we have 26 equations: M_p = R_X(p)^(-1) @ Inner @ R_X(p)

If we pick any permutation as a candidate for R_X, we can compute Inner from M_0,
then check if the derived Inner gives correct M_p for all other positions.
"""

import string
import re
from collections import defaultdict
import random
import itertools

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
    return sample_pt, sample_ct

def build_sample_perms(sample_pt, sample_ct):
    """Build permutations from sample data only."""
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    by_pos = defaultdict(dict)

    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        pt_inner = pb[idx(sample_pt[i])]
        ct_inner = pb[idx(sample_ct[i])]
        by_pos[x_pos][pt_inner] = ct_inner

    # Complete to involutions
    complete = {}
    for pos, partial in by_pos.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[pos] = [partial[i] for i in range(N)]

    return complete

def rotor_forward(rotor_base, x, pos):
    return (rotor_base[(x + pos) % N] - pos) % N

def rotor_forward_perm(rotor_base, pos):
    return [rotor_forward(rotor_base, x, pos) for x in range(N)]

def score_rotor_on_sample(rotor, sample_perms):
    """Score how well a rotor explains the sample permutations."""
    if len(sample_perms) == 0:
        return 0, 0

    # Pick first position to compute Inner
    positions = sorted(sample_perms.keys())
    p0 = positions[0]
    M0 = sample_perms[p0]

    R_perm0 = rotor_forward_perm(rotor, p0)
    R_inv0 = compute_inverse(R_perm0)
    Inner = compose(R_perm0, compose(M0, R_inv0))

    # Check all other positions
    correct = 1  # First position is correct by construction
    total = len(positions)

    for p in positions[1:]:
        M_p = sample_perms[p]
        R_perm = rotor_forward_perm(rotor, p)
        R_inv = compute_inverse(R_perm)
        expected = compose(R_inv, compose(Inner, R_perm))
        if expected == M_p:
            correct += 1

    return correct, total

def genetic_search(sample_perms, population_size=200, generations=5000):
    """Genetic algorithm to find rotor X."""
    # Initialize population
    population = []
    for _ in range(population_size):
        r = list(range(N))
        random.shuffle(r)
        population.append(r)

    best_score = 0
    best_rotor = None

    for gen in range(generations):
        # Score all
        scored = []
        for r in population:
            score, total = score_rotor_on_sample(r, sample_perms)
            scored.append((score, r))

        scored.sort(reverse=True)

        if scored[0][0] > best_score:
            best_score = scored[0][0]
            best_rotor = scored[0][1][:]
            total = len(sample_perms)
            print(f"Gen {gen}: {best_score}/{total}")

            if best_score == total:
                print("FOUND PERFECT ROTOR X!")
                return best_rotor

        # Selection
        survivors = [r for _, r in scored[:population_size // 2]]

        # Crossover
        children = []
        while len(children) < population_size // 2:
            p1, p2 = random.sample(survivors, 2)
            child = order_crossover(p1, p2)
            children.append(child)

        # Mutation
        new_pop = []
        for r in survivors + children:
            if random.random() < 0.05:
                r = mutate(r)
            new_pop.append(r)

        # Fresh blood
        for _ in range(population_size // 10):
            r = list(range(N))
            random.shuffle(r)
            new_pop.append(r)

        population = new_pop[:population_size]

    return best_rotor

def order_crossover(p1, p2):
    a, b = sorted(random.sample(range(N), 2))
    child = [None] * N
    child[a:b+1] = p1[a:b+1]
    remaining = [x for x in p2 if x not in child[a:b+1]]
    j = 0
    for i in range(N):
        if child[i] is None:
            child[i] = remaining[j]
            j += 1
    return child

def mutate(r):
    r = r[:]
    i, j = random.sample(range(N), 2)
    r[i], r[j] = r[j], r[i]
    return r

def hill_climb(sample_perms, restarts=100, iterations=10000):
    """Hill climbing with restarts."""
    best_overall = None
    best_overall_score = 0

    for restart in range(restarts):
        current = list(range(N))
        random.shuffle(current)
        current_score, total = score_rotor_on_sample(current, sample_perms)

        for it in range(iterations):
            # Try swap
            i, j = random.sample(range(N), 2)
            candidate = current[:]
            candidate[i], candidate[j] = candidate[j], candidate[i]

            score, _ = score_rotor_on_sample(candidate, sample_perms)

            if score >= current_score:
                current = candidate
                current_score = score

                if score > best_overall_score:
                    best_overall_score = score
                    best_overall = current[:]
                    print(f"Restart {restart}, iter {it}: {score}/{total}")

                    if score == total:
                        return best_overall

    return best_overall

def systematic_search(sample_perms):
    """
    More systematic search using the conjugacy structure.

    For consecutive positions p and p+1:
    M_{p+1} = C^(-1) @ M_p @ C
    where C = R(p+1) @ R(p)^(-1)

    C depends on the rotor wiring in a specific way.
    """
    positions = sorted(sample_perms.keys())

    # Find consecutive positions
    consecutive = []
    for i in range(len(positions)):
        p = positions[i]
        q = (p + 1) % N
        if q in sample_perms:
            consecutive.append((p, q))

    print(f"Found {len(consecutive)} consecutive pairs in sample data")

    # For each consecutive pair, the conjugator C must satisfy:
    # C @ M_q = M_p @ C
    # Or equivalently: M_q = C^(-1) @ M_p @ C

    # The conjugator C = R(q) @ R(p)^(-1) has a specific structure based on R.

    # Let's analyze the structure:
    # R(p)(x) = (R_base[(x+p)%26] - p) % 26
    # R(q)(x) = (R_base[(x+q)%26] - q) % 26 where q = p+1

    # C(x) = R(q)(R(p)^(-1)(x))
    # R(p)^(-1)(y) = (R_inv[(y+p)%26] - p) % 26
    # C(x) = R(q)((R_inv[(x+p)%26] - p) % 26)
    #      = (R_base[((R_inv[(x+p)%26] - p) + p + 1) % 26] - p - 1) % 26
    #      = (R_base[(R_inv[(x+p)%26] + 1) % 26] - p - 1) % 26

    # So C depends on both the position p and the rotor wiring.

    # Key observation: C(x) for fixed x depends on R_inv[(x+p)%26],
    # which is the position of value (x+p)%26 in R_base.

    # This gives us a relationship between the rotor entries.

    return None  # Complex analysis, fall back to search

def main():
    sample_pt, sample_ct = parse_log('rotor_cipher.log')
    print(f"Sample length: {len(sample_pt)}")
    print(f"Sample PT: {sample_pt[:30]}...")
    print(f"Sample CT: {sample_ct[:30]}...")

    sample_perms = build_sample_perms(sample_pt, sample_ct)
    print(f"\nBuilt {len(sample_perms)} complete sample permutations")

    print(f"Positions covered: {sorted(sample_perms.keys())}")

    # Check if all 26 positions are covered
    if len(sample_perms) == 26:
        print("All 26 X positions covered!")
    else:
        print(f"Only {len(sample_perms)}/26 positions covered")

    print("\n=== Hill Climbing Search ===")
    rotor_x = hill_climb(sample_perms, restarts=50, iterations=5000)

    if rotor_x:
        score, total = score_rotor_on_sample(rotor_x, sample_perms)
        print(f"\nBest rotor X: {''.join(chr_idx(r) for r in rotor_x)}")
        print(f"Score: {score}/{total}")

        if score == total:
            print("\n*** FOUND CORRECT ROTOR X ***")

            # Compute Inner
            positions = sorted(sample_perms.keys())
            p0 = positions[0]
            M0 = sample_perms[p0]
            R_perm0 = rotor_forward_perm(rotor_x, p0)
            R_inv0 = compute_inverse(R_perm0)
            Inner = compose(R_perm0, compose(M0, R_inv0))

            inner_fixed = [i for i in range(N) if Inner[i] == i]
            print(f"Inner fixed points: {[chr_idx(f) for f in inner_fixed]}")

            # Inner = R_Y(J)^(-1) @ R_Z(B)^(-1) @ Ref @ R_Z(B) @ R_Y(J)
            # We can use this + other groups to find Y, Z, Ref

if __name__ == "__main__":
    main()
