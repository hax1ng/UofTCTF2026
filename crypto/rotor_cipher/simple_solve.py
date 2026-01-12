#!/usr/bin/env python3
"""
Simple solver - focuses on sample data only, fast hill climbing.
"""

import random
import time
from itertools import combinations

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

SELF_ENC_POS = [3, 19, 27]
SELF_ENC_INPUTS = [idx('Q'), idx('B'), idx('E')]

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_positions(notches, starts, length):
    positions = []
    pos = list(starts)
    x_notch, y_notch = notches
    for _ in range(length):
        was1 = (pos[0] == x_notch)
        pos[0] = (pos[0] + 1) % N
        if was1:
            was2 = (pos[1] == y_notch)
            pos[1] = (pos[1] + 1) % N
            if was2:
                pos[2] = (pos[2] + 1) % N
        positions.append(tuple(pos))
    return positions

def sample_score(RX, RY, RZ, Ref, positions):
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    matches = 0
    for i, (p1, p2, p3) in enumerate(positions):
        c = sample_pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, p1, c)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, p3, c)
        c = rotor_inv_at_pos(ry_inv, p2, c)
        c = rotor_inv_at_pos(rx_inv, p1, c)
        c = sample_pb[c]
        if c == idx(sample_ct[i]):
            matches += 1
    return matches

def build_reflector_2fixed(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(12):
        a, b = others[2*i], others[2*i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_ref(ref, f1, f2):
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

def solve(f1, f2, x_notch, y_notch, max_time=10):
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    
    best_score = 0
    best_config = None
    
    start = time.time()
    while time.time() - start < max_time:
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        
        Ref = build_reflector_2fixed(f1, f2)
        score = sample_score(RX, RY, RZ, Ref, positions)
        
        no_improve = 0
        while no_improve < 1000:
            choice = random.random()
            
            if choice < 0.25:
                new_RX = mutate_perm(RX)
                new_score = sample_score(new_RX, RY, RZ, Ref, positions)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.5:
                new_RY = mutate_perm(RY)
                new_score = sample_score(RX, new_RY, RZ, Ref, positions)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_score = sample_score(RX, RY, new_RZ, Ref, positions)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref(Ref, f1, f2)
                new_score = sample_score(RX, RY, RZ, new_Ref, positions)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                else:
                    no_improve += 1
        
        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:])
            
            if score == 35:
                return best_config
    
    return best_config

def main():
    print("=== Simple Sample Solver ===\n", flush=True)
    
    start = time.time()
    best_score = 0
    best_result = None
    
    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)
    
    for fp_idx, (f1, f2) in enumerate(fixed_pairs):
        if time.time() - start > 600:
            break
        
        for x_notch in range(N):
            for y_notch in range(N):
                result = solve(f1, f2, x_notch, y_notch, max_time=0.5)
                
                if result and result[0] > best_score:
                    best_score = result[0]
                    best_result = (result, f1, f2, x_notch, y_notch)
                    
                    print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_notch)},{chr_idx(y_notch)}): "
                          f"{best_score}/35", flush=True)
                    
                    if best_score == 35:
                        score, RX, RY, RZ, Ref = result
                        rx_str = ''.join(chr_idx(r) for r in RX)
                        ry_str = ''.join(chr_idx(r) for r in RY)
                        rz_str = ''.join(chr_idx(r) for r in RZ)
                        pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                       for i in range(N) if i < Ref[i]])
                        ref_str = '_'.join(''.join(p) for p in pairs)
                        print(f"\n=== SOLUTION FOUND! ===")
                        print(f"RX: {rx_str}")
                        print(f"RY: {ry_str}")
                        print(f"RZ: {rz_str}")
                        print(f"Ref: {pairs}")
                        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                        return
        
        print(f"Pair {fp_idx+1}/325 ({time.time()-start:.0f}s)", flush=True)
    
    print(f"\n=== Final ({time.time()-start:.1f}s) ===")
    if best_result:
        result, f1, f2, x_n, y_n = best_result
        print(f"Best: {best_score}/35")

if __name__ == "__main__":
    main()
