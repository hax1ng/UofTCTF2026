#!/usr/bin/env python3
"""
Constraint derivation solver for Rotor Cipher.

Uses self-encryption constraints to DERIVE rotor entries rather than randomly search.
"""

import random
import time
import re
from itertools import combinations, product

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
SELF_ENC_INPUTS = [idx('Q'), idx('B'), idx('E')]  # Q=16, B=1, E=4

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

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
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

def add_constraint(constraints, index, value):
    index = index % N
    value = value % N
    if index in constraints:
        if constraints[index] != value:
            return False
    else:
        constraints[index] = value
    return True

def is_valid_partial(constraints):
    values = list(constraints.values())
    return len(values) == len(set(values))

def extend_to_perm(constraints, sample_constraints=None):
    """
    Extend partial constraints to full permutation.
    If sample_constraints provided, try to use those too.
    """
    perm = [None] * N
    used = set()
    
    for idx, val in constraints.items():
        if perm[idx] is not None and perm[idx] != val:
            return None
        perm[idx] = val
        used.add(val)
    
    if sample_constraints:
        for idx, val in sample_constraints.items():
            if idx in constraints:
                continue  # Already set
            if perm[idx] is not None and perm[idx] != val:
                continue  # Conflict, skip
            if val in used:
                continue  # Value already used
            perm[idx] = val
            used.add(val)
    
    unused = [v for v in range(N) if v not in used]
    unfilled = [i for i in range(N) if perm[i] is None]
    
    if len(unused) != len(unfilled):
        return None
    
    # Random assignment of remaining
    random.shuffle(unused)
    for i, v in zip(unfilled, unused):
        perm[i] = v
    
    return perm

def build_reflector(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(12):
        a, b = others[2*i], others[2*i+1]
        ref[a], ref[b] = b, a
    return ref

def derive_and_solve(f1, f2, x_notch, y_notch, eq_case, num_tries=50):
    """
    Derive rotor constraints from self-encryption and try to extend.
    """
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    se_positions = [positions[p] for p in SELF_ENC_POS]
    
    x_pos = [p[0] for p in se_positions]
    y_pos = [p[1] for p in se_positions]
    z_pos = [p[2] for p in se_positions]
    
    i, j = eq_case
    k = 3 - i - j
    targets = [None, None, None]
    targets[i] = f1
    targets[j] = f1
    targets[k] = f2
    
    best_score = 0
    best_config = None
    
    # Check if z positions are same for the equal pair
    z_same = (z_pos[i] == z_pos[j])
    y_same = (y_pos[i] == y_pos[j])
    x_same = (x_pos[i] == x_pos[j])
    
    # For the equal pair (i, j), if z positions are same, b values must be equal
    # Let's enumerate the distinct b values we need
    
    # We have 3 equations:
    # RZ[(b_0 + z_0) % N] = (f_0 + z_0) % N  where f_0 = targets[0]
    # RZ[(b_1 + z_1) % N] = (f_1 + z_1) % N  where f_1 = targets[1]
    # RZ[(b_2 + z_2) % N] = (f_2 + z_2) % N  where f_2 = targets[2]
    
    # If z_same and targets[i] == targets[j], then b_i must equal b_j
    
    for attempt in range(num_tries):
        # Enumerate possible b values
        if z_same:
            # b[i] = b[j], so only 2 distinct b values
            b_ij = random.randint(0, N-1)
            b_k = random.randint(0, N-1)
            b_vals = [None, None, None]
            b_vals[i] = b_ij
            b_vals[j] = b_ij
            b_vals[k] = b_k
        else:
            # All 3 can be different
            b_vals = [random.randint(0, N-1) for _ in range(3)]
        
        # Derive RZ constraints
        rz_constraints = {}
        valid = True
        for se_idx in range(3):
            b = b_vals[se_idx]
            z = z_pos[se_idx]
            f = targets[se_idx]
            
            rz_idx = (b + z) % N
            rz_val = (f + z) % N
            
            if not add_constraint(rz_constraints, rz_idx, rz_val):
                valid = False
                break
        
        if not valid or not is_valid_partial(rz_constraints):
            continue
        
        # Now we need a values such that RY_y(a) = b
        # Similarly, if y_same for the equal pair, a[i] must equal a[j]
        
        for a_attempt in range(10):
            if y_same and z_same:
                a_ij = random.randint(0, N-1)
                a_k = random.randint(0, N-1)
                a_vals = [None, None, None]
                a_vals[i] = a_ij
                a_vals[j] = a_ij
                a_vals[k] = a_k
            else:
                a_vals = [random.randint(0, N-1) for _ in range(3)]
            
            # Derive RY constraints: RY[(a + y) % N] = (b + y) % N
            ry_constraints = {}
            valid = True
            for se_idx in range(3):
                a = a_vals[se_idx]
                y = y_pos[se_idx]
                b = b_vals[se_idx]
                
                ry_idx = (a + y) % N
                ry_val = (b + y) % N
                
                if not add_constraint(ry_constraints, ry_idx, ry_val):
                    valid = False
                    break
            
            if not valid or not is_valid_partial(ry_constraints):
                continue
            
            # Derive RX constraints: RX[(L + x) % N] = (a + x) % N
            rx_constraints = {}
            for se_idx in range(3):
                L = SELF_ENC_INPUTS[se_idx]
                x = x_pos[se_idx]
                a = a_vals[se_idx]
                
                rx_idx = (L + x) % N
                rx_val = (a + x) % N
                
                if not add_constraint(rx_constraints, rx_idx, rx_val):
                    valid = False
                    break
            
            if not valid or not is_valid_partial(rx_constraints):
                continue
            
            # Now extend to full permutations
            RZ = extend_to_perm(rz_constraints)
            if RZ is None:
                continue
            
            RY = extend_to_perm(ry_constraints)
            if RY is None:
                continue
            
            RX = extend_to_perm(rx_constraints)
            if RX is None:
                continue
            
            # Build reflector and score
            Ref = build_reflector(f1, f2)
            score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
            
            if score > best_score:
                best_score = score
                best_config = (score, RX[:], RY[:], RZ[:], Ref[:])
                
                # If good score, try optimizing reflector
                if score >= 25:
                    for _ in range(50):
                        Ref2 = build_reflector(f1, f2)
                        s2 = sample_score(RX, RY, RZ, Ref2, x_notch, y_notch)
                        if s2 > best_score:
                            best_score = s2
                            best_config = (s2, RX[:], RY[:], RZ[:], Ref2[:])
                    
                    if best_score == 35:
                        return best_config
    
    return best_config

def main():
    print("=== Constraint Derivation Solver ===\n", flush=True)
    
    start = time.time()
    best_score = 0
    best_result = None
    
    equality_cases = [(0, 1), (0, 2), (1, 2)]
    fixed_pairs = list(combinations(range(N), 2))
    
    total = len(fixed_pairs) * 26 * 26 * 3
    tested = 0
    
    for f1, f2 in fixed_pairs:
        for x_notch in range(N):
            for y_notch in range(N):
                for eq_case in equality_cases:
                    tested += 1
                    
                    result = derive_and_solve(f1, f2, x_notch, y_notch, eq_case, num_tries=30)
                    
                    if result and result[0] > best_score:
                        best_score = result[0]
                        best_result = (result, f1, f2, x_notch, y_notch, eq_case)
                        
                        print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_notch)},{chr_idx(y_notch)}) "
                              f"eq={eq_case}: {best_score}/35", flush=True)
                        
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
                    
                    if tested % 5000 == 0:
                        pct = 100 * tested / total
                        elapsed = time.time() - start
                        print(f"Progress: {tested}/{total} ({pct:.1f}%) best={best_score}/35 ({elapsed:.1f}s)", flush=True)
        
        if time.time() - start > 300:
            print("Time limit reached")
            break
    
    print(f"\n=== Final ({time.time()-start:.1f}s) ===")
    if best_result:
        result, f1, f2, x_n, y_n, eq = best_result
        print(f"Best: {best_score}/35")
        print(f"Config: fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)}) eq={eq}")

if __name__ == "__main__":
    main()
