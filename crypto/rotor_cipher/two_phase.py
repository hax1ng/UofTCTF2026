#!/usr/bin/env python3
"""
Two-phase search:
1. First find good candidates without strict constraints
2. Then refine the best candidates with more iterations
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

def create_pb():
    pb = list(range(N))
    for a, b in sample_pb_pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

pb = create_pb()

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

def mutate_perm(p):
    new = p[:]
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

def phase1_worker(args):
    """Quick search to find promising configurations."""
    seed, max_time = args
    random.seed(seed)
    
    best_score = 0
    best_config = None
    start = time.time()
    
    while time.time() - start < max_time:
        f1, f2 = sorted(random.sample(range(N), 2))
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        x_notch = random.randint(0, N-1)
        y_notch = random.randint(0, N-1)
        Ref = random_reflector_2fixed(f1, f2)
        
        score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
        
        # Quick hill climb
        no_improve = 0
        while no_improve < 3000:
            choice = random.random()
            
            if choice < 0.35:
                new_RX = mutate_perm(RX)
                new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            
            if score == 35:
                return (35, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
        
        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
    
    return best_config

def phase2_refine(config, max_time=60):
    """Intensive refinement of a promising configuration."""
    score, RX, RY, RZ, Ref, x_notch, y_notch, f1, f2 = config
    
    start = time.time()
    best_score = score
    
    while time.time() - start < max_time:
        no_improve = 0
        while no_improve < 20000:
            choice = random.random()
            
            if choice < 0.35:
                new_RX = mutate_perm(RX)
                new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            
            if score == 35:
                return (35, RX, RY, RZ, Ref, x_notch, y_notch, f1, f2)
            
            if score > best_score:
                best_score = score
    
    return (score, RX, RY, RZ, Ref, x_notch, y_notch, f1, f2)

def main():
    print("=== Two-Phase Search ===", flush=True)
    
    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)
    
    start = time.time()
    
    # Phase 1: Collect promising candidates
    print("Phase 1: Collecting candidates...", flush=True)
    candidates = []
    
    for batch in range(15):
        tasks = [(int(time.time() * 1000000) + i + batch * 10000, 40) for i in range(ncpu)]
        
        with Pool(ncpu) as pool:
            results = pool.map(phase1_worker, tasks)
        
        for result in results:
            if result:
                candidates.append(result)
                if result[0] >= 30:
                    print(f"  Candidate: {result[0]}/35 at X@{chr_idx(result[5])}, Y@{chr_idx(result[6])}", flush=True)
                
                if result[0] == 35:
                    score, RX, RY, RZ, Ref, x_n, y_n, f1, f2 = result
                    rx_str = ''.join(chr_idx(r) for r in RX)
                    ry_str = ''.join(chr_idx(r) for r in RY)
                    rz_str = ''.join(chr_idx(r) for r in RZ)
                    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                   for i in range(N) if i < Ref[i]])
                    ref_str = '_'.join(''.join(p) for p in pairs)
                    print(f"\nRX: {rx_str}")
                    print(f"RY: {ry_str}")
                    print(f"RZ: {rz_str}")
                    print(f"Ref: {pairs}")
                    print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                    return
    
    print(f"\nPhase 1 complete: {len(candidates)} candidates", flush=True)
    
    # Sort and take top candidates
    candidates.sort(key=lambda x: x[0], reverse=True)
    top = candidates[:10]
    print(f"Top scores: {[c[0] for c in top]}", flush=True)
    
    # Phase 2: Refine top candidates
    print("\nPhase 2: Refining top candidates...", flush=True)
    best_overall = 0
    best_result = None
    
    for i, config in enumerate(top):
        if time.time() - start > 900:
            break
            
        print(f"  Refining candidate {i+1} (score {config[0]})...", flush=True)
        refined = phase2_refine(config, max_time=60)
        
        if refined[0] > best_overall:
            best_overall = refined[0]
            best_result = refined
            print(f"    Improved to {refined[0]}/35", flush=True)
        
        if refined[0] == 35:
            score, RX, RY, RZ, Ref, x_n, y_n, f1, f2 = refined
            rx_str = ''.join(chr_idx(r) for r in RX)
            ry_str = ''.join(chr_idx(r) for r in RY)
            rz_str = ''.join(chr_idx(r) for r in RZ)
            pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                           for i in range(N) if i < Ref[i]])
            ref_str = '_'.join(''.join(p) for p in pairs)
            print(f"\nRX: {rx_str}")
            print(f"RY: {ry_str}")
            print(f"RZ: {rz_str}")
            print(f"Ref: {pairs}")
            print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
            return
    
    print(f"\n=== Final: {best_overall}/35 ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        score, RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_result
        rx_str = ''.join(chr_idx(r) for r in RX)
        ry_str = ''.join(chr_idx(r) for r in RY)
        rz_str = ''.join(chr_idx(r) for r in RZ)
        print(f"RX: {rx_str}")
        print(f"RY: {ry_str}")
        print(f"RZ: {rz_str}")
        pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                       for i in range(N) if i < Ref[i]])
        print(f"Ref: {pairs}")

if __name__ == "__main__":
    main()
