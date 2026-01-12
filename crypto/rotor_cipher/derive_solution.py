#!/usr/bin/env python3
"""
Use known RY and sample data to derive other components.
Key insight: For sample data with order XYZ, we can work backwards.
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

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

# Known RY
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RY = [idx(c) for c in RY_str]

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

# Build plugboard
pb = list(range(N))
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

def encrypt_sample(RX, RZ, Ref):
    """Encrypt sample and return matches."""
    result = []
    for i in range(len(sample_pt)):
        r1_pos = (idx('O') + 1 + i) % N
        r2_pos = idx('J')
        r3_pos = idx('B')
        
        # Apply plugboard
        x = pb[idx(sample_pt[i])]
        
        # Forward: X -> Y -> Z
        RX_perm = rotor_forward_perm(RX, r1_pos)
        RY_perm = rotor_forward_perm(RY, r2_pos)
        RZ_perm = rotor_forward_perm(RZ, r3_pos)
        
        x = RX_perm[x]
        x = RY_perm[x]
        x = RZ_perm[x]
        
        # Reflector
        x = Ref[x]
        
        # Backward: Z^-1 -> Y^-1 -> X^-1
        x = compute_inverse(RZ_perm)[x]
        x = compute_inverse(RY_perm)[x]
        x = compute_inverse(RX_perm)[x]
        
        # Apply plugboard
        x = pb[x]
        result.append(chr_idx(x))
    
    encrypted = ''.join(result)
    matches = sum(1 for a, b in zip(encrypted, sample_ct) if a == b)
    return encrypted, matches

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def random_involution():
    """Generate random involution with 2 fixed points."""
    fixed = random.sample(range(N), 2)
    remaining = [i for i in range(N) if i not in fixed]
    random.shuffle(remaining)
    ref = list(range(N))
    for i in range(0, len(remaining), 2):
        a, b = remaining[i], remaining[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    p = p[:]
    i, j = random.sample(range(N), 2)
    p[i], p[j] = p[j], p[i]
    return p

def mutate_involution(ref):
    ref = ref[:]
    pairs = [(i, ref[i]) for i in range(N) if ref[i] > i]
    if len(pairs) >= 2:
        (a, b), (c, d) = random.sample(pairs, 2)
        if random.random() < 0.5:
            ref[a], ref[c] = c, a
            ref[b], ref[d] = d, b
        else:
            ref[a], ref[d] = d, a
            ref[b], ref[c] = c, b
    return ref

def search():
    """Intensive search for RX, RZ, Ref."""
    best_RX = random_perm()
    best_RZ = random_perm()
    best_Ref = random_involution()
    _, best_matches = encrypt_sample(best_RX, best_RZ, best_Ref)
    
    print(f"Initial: {best_matches}/35 matches")
    
    for trial in range(500):
        # Random restart
        RX = random_perm()
        RZ = random_perm()
        Ref = random_involution()
        _, matches = encrypt_sample(RX, RZ, Ref)
        
        # Hill climb
        for _ in range(2000):
            # Try mutating each component
            new_RX = mutate_perm(RX)
            _, m = encrypt_sample(new_RX, RZ, Ref)
            if m >= matches:
                RX, matches = new_RX, m
            
            new_RZ = mutate_perm(RZ)
            _, m = encrypt_sample(RX, new_RZ, Ref)
            if m >= matches:
                RZ, matches = new_RZ, m
            
            new_Ref = mutate_involution(Ref)
            _, m = encrypt_sample(RX, RZ, new_Ref)
            if m >= matches:
                Ref, matches = new_Ref, m
            
            if matches == 35:
                break
        
        if matches > best_matches:
            best_matches = matches
            best_RX, best_RZ, best_Ref = RX[:], RZ[:], Ref[:]
            enc, _ = encrypt_sample(best_RX, best_RZ, best_Ref)
            print(f"Trial {trial}: {best_matches}/35 matches")
            print(f"  RX: {''.join(chr_idx(r) for r in best_RX)}")
            print(f"  RZ: {''.join(chr_idx(r) for r in best_RZ)}")
            print(f"  Got: {enc}")
            print(f"  Exp: {sample_ct}")
        
        if best_matches == 35:
            print("\n*** SOLUTION FOUND ***")
            break
    
    return best_RX, best_RZ, best_Ref, best_matches

if __name__ == "__main__":
    RX, RZ, Ref, matches = search()
    
    print(f"\nFinal: {matches}/35")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {RY_str}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    
    pairs = [(i, Ref[i]) for i in range(N) if Ref[i] > i]
    fixed = [i for i in range(N) if Ref[i] == i]
    print(f"Ref fixed: {[chr_idx(f) for f in fixed]}")
    print(f"Ref pairs: {[(chr_idx(a), chr_idx(b)) for a, b in sorted(pairs)]}")
