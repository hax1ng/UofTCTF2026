#!/usr/bin/env python3
"""
Genetic algorithm solver.
"""

import random
import time
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_positions(x_notch, y_notch, x_start, y_start, z_start, length):
    positions = []
    x_pos, y_pos, z_pos = x_start, y_start, z_start
    for _ in range(length):
        x_was = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was:
            y_was = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)
    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = pb[c]
        if c == idx(sample_ct[i]):
            matches += 1
    return matches

def random_reflector_2fixed(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(0, 24, 2):
        a, b = others[i], others[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p, strength=1):
    new = p[:]
    for _ in range(strength):
        i, j = random.sample(range(N), 2)
        new[i], new[j] = new[j], new[i]
    return new

def mutate_ref_2fixed(ref, f1, f2):
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

def crossover_perm(p1, p2):
    """Partially mapped crossover for permutations."""
    size = len(p1)
    child = [-1] * size
    a, b = sorted(random.sample(range(size), 2))
    child[a:b] = p1[a:b]
    for i in range(a, b):
        if p2[i] not in child:
            j = i
            while a <= j < b:
                j = p2.index(p1[j])
            child[j] = p2[i]
    for i in range(size):
        if child[i] == -1:
            child[i] = p2[i]
    return child

def random_individual():
    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)
    f1, f2 = sorted(random.sample(range(N), 2))
    Ref = random_reflector_2fixed(f1, f2)
    x_notch = random.randint(0, N-1)
    y_notch = random.randint(0, N-1)
    return (RX, RY, RZ, Ref, x_notch, y_notch, f1, f2)

def fitness(ind):
    RX, RY, RZ, Ref, x_notch, y_notch, f1, f2 = ind
    return sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

def mutate(ind):
    RX, RY, RZ, Ref, x_notch, y_notch, f1, f2 = ind
    choice = random.random()
    if choice < 0.35:
        RX = mutate_perm(RX, random.randint(1, 3))
    elif choice < 0.55:
        RY = mutate_perm(RY, random.randint(1, 3))
    elif choice < 0.75:
        RZ = mutate_perm(RZ, random.randint(1, 3))
    elif choice < 0.90:
        Ref = mutate_ref_2fixed(Ref, f1, f2)
    else:
        # Change notches
        if random.random() < 0.5:
            x_notch = random.randint(0, N-1)
        else:
            y_notch = random.randint(0, N-1)
    return (RX, RY, RZ, Ref, x_notch, y_notch, f1, f2)

def crossover(ind1, ind2):
    RX1, RY1, RZ1, Ref1, xn1, yn1, f1_1, f2_1 = ind1
    RX2, RY2, RZ2, Ref2, xn2, yn2, f1_2, f2_2 = ind2
    
    RX = crossover_perm(RX1, RX2) if random.random() < 0.5 else crossover_perm(RX2, RX1)
    RY = crossover_perm(RY1, RY2) if random.random() < 0.5 else crossover_perm(RY2, RY1)
    RZ = crossover_perm(RZ1, RZ2) if random.random() < 0.5 else crossover_perm(RZ2, RZ1)
    
    # Inherit fixed points and reflector from better parent
    if fitness(ind1) >= fitness(ind2):
        f1, f2 = f1_1, f2_1
        Ref = Ref1[:]
    else:
        f1, f2 = f1_2, f2_2
        Ref = Ref2[:]
    
    x_notch = xn1 if random.random() < 0.5 else xn2
    y_notch = yn1 if random.random() < 0.5 else yn2
    
    return (RX, RY, RZ, Ref, x_notch, y_notch, f1, f2)

def hill_climb(ind, max_iters=500):
    score = fitness(ind)
    for _ in range(max_iters):
        new_ind = mutate(ind)
        new_score = fitness(new_ind)
        if new_score >= score:
            ind = new_ind
            score = new_score
        if score == 35:
            break
    return ind, score

print("=== Genetic Algorithm Solver ===", flush=True)

POP_SIZE = 100
GENERATIONS = 100
ELITE_SIZE = 10
MUTATION_RATE = 0.3

start = time.time()
best_ever = 0
best_individual = None

# Initialize population
population = [random_individual() for _ in range(POP_SIZE)]

for gen in range(GENERATIONS):
    if time.time() - start > 180:
        break

    # Evaluate fitness
    scores = [(ind, fitness(ind)) for ind in population]
    scores.sort(key=lambda x: x[1], reverse=True)
    
    best_gen = scores[0][1]
    if best_gen > best_ever:
        best_ever = best_gen
        best_individual = scores[0][0]
        RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_individual
        print(f"Gen {gen}: New best {best_gen}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)
    
    if best_ever == 35:
        break
    
    # Selection (tournament)
    new_pop = []
    
    # Keep elites
    for i in range(ELITE_SIZE):
        new_pop.append(scores[i][0])
    
    # Hill climb top individuals
    for i in range(min(5, len(scores))):
        improved, score = hill_climb(scores[i][0], 200)
        if score > best_ever:
            best_ever = score
            best_individual = improved
            RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_individual
            print(f"Gen {gen} HC: New best {score}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)
        if score == 35:
            break
        new_pop.append(improved)
    
    if best_ever == 35:
        break
    
    # Breed new individuals
    while len(new_pop) < POP_SIZE:
        # Tournament selection
        t1 = random.sample(scores, 3)
        t2 = random.sample(scores, 3)
        p1 = max(t1, key=lambda x: x[1])[0]
        p2 = max(t2, key=lambda x: x[1])[0]
        
        child = crossover(p1, p2)
        if random.random() < MUTATION_RATE:
            child = mutate(child)
        new_pop.append(child)
    
    population = new_pop

print(f"\n=== Final ({time.time()-start:.1f}s) ===", flush=True)
if best_individual:
    RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_individual
    print(f"Best: {best_ever}/35")
    rx_str = ''.join(chr_idx(r) for r in RX)
    ry_str = ''.join(chr_idx(r) for r in RY)
    rz_str = ''.join(chr_idx(r) for r in RZ)
    print(f"RX: {rx_str}")
    print(f"RY: {ry_str}")
    print(f"RZ: {rz_str}")
    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                   for i in range(N) if i < Ref[i]])
    print(f"Ref: {pairs}")

    if best_ever == 35:
        ref_str = '_'.join(''.join(p) for p in pairs)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
