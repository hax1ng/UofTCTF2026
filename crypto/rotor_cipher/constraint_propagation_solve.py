#!/usr/bin/env python3
"""
Cascaded Constraint Propagation Solver for Rotor Cipher.

Key insight: Instead of random search, enumerate intermediate values
and derive rotor entries directly from self-encryption constraints.
"""

import time
import re
from itertools import product, combinations
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

# Self-encryption: positions 3, 19, 27 with inputs Q, B, E (after plugboard)
SELF_ENC_POS = [3, 19, 27]
SELF_ENC_INPUTS = [idx('Q'), idx('B'), idx('E')]

def get_positions(notches, starts, length):
    """Compute rotor positions at each character."""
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

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def add_constraint(constraints, index, value):
    """Add constraint: R[index] = value. Return False if conflict."""
    index = index % N
    value = value % N
    if index in constraints:
        if constraints[index] != value:
            return False  # Conflict!
    else:
        constraints[index] = value
    return True

def is_valid_partial_perm(constraints):
    """Check if constraints can form a valid permutation (no duplicate values)."""
    values = list(constraints.values())
    return len(values) == len(set(values))

def extend_perm(constraints):
    """Try to extend partial constraints to a full permutation."""
    perm = [None] * N
    used = set()
    
    for idx, val in constraints.items():
        if perm[idx] is not None and perm[idx] != val:
            return None  # Conflict
        perm[idx] = val
        used.add(val)
    
    # Fill remaining with unused values
    unused = [v for v in range(N) if v not in used]
    unfilled = [i for i in range(N) if perm[i] is None]
    
    if len(unused) != len(unfilled):
        return None  # Can't complete
    
    for i, v in zip(unfilled, unused):
        perm[i] = v
    
    return perm

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    """Score against sample data."""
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

def build_reflector(f1, f2, pairs_order=None):
    """Build reflector with fixed points f1, f2."""
    ref = list(range(N))
    others = [i for i in range(N) if i != f1 and i != f2]
    if pairs_order:
        for i in range(0, 24, 2):
            a, b = others[pairs_order[i]], others[pairs_order[i+1]]
            ref[a], ref[b] = b, a
    else:
        # Default pairing
        for i in range(0, 24, 2):
            a, b = others[i], others[i+1]
            ref[a], ref[b] = b, a
    return ref

def constraint_solve(f1, f2, x_notch, y_notch, equality_case):
    """
    Solve using constraint propagation.
    
    equality_case: tuple (i, j) indicating which two self-enc positions
                   share the same fixed point (f1), and the third gets f2.
    """
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    
    # Get positions at self-encryption indices
    se_positions = [positions[i] for i in SELF_ENC_POS]
    x_pos = [p[0] for p in se_positions]
    y_pos = [p[1] for p in se_positions]
    z_pos = [p[2] for p in se_positions]
    
    # Determine which fixed point each self-enc hits
    i, j = equality_case
    k = 3 - i - j  # The third index
    targets = [None, None, None]
    targets[i] = f1
    targets[j] = f1
    targets[k] = f2
    
    best_score = 0
    best_config = None
    
    # Enumerate b values (intermediate Y->Z outputs)
    for b_tuple in product(range(N), repeat=3):
        b_vals = list(b_tuple)
        
        # Derive RZ constraints from self-encryption
        rz_constraints = {}
        valid = True
        for idx_se in range(3):
            b = b_vals[idx_se]
            z = z_pos[idx_se]
            f = targets[idx_se]
            
            rz_index = (b + z) % N
            rz_value = (f + z) % N
            
            if not add_constraint(rz_constraints, rz_index, rz_value):
                valid = False
                break
        
        if not valid or not is_valid_partial_perm(rz_constraints):
            continue
        
        # Now enumerate a values (intermediate X->Y outputs)
        for a_tuple in product(range(N), repeat=3):
            a_vals = list(a_tuple)
            
            # Derive RY constraints
            ry_constraints = {}
            valid = True
            for idx_se in range(3):
                a = a_vals[idx_se]
                y = y_pos[idx_se]
                b = b_vals[idx_se]
                
                ry_index = (a + y) % N
                ry_value = (b + y) % N
                
                if not add_constraint(ry_constraints, ry_index, ry_value):
                    valid = False
                    break
            
            if not valid or not is_valid_partial_perm(ry_constraints):
                continue
            
            # Derive RX constraints
            rx_constraints = {}
            for idx_se in range(3):
                L = SELF_ENC_INPUTS[idx_se]
                x = x_pos[idx_se]
                a = a_vals[idx_se]
                
                rx_index = (L + x) % N
                rx_value = (a + x) % N
                
                if not add_constraint(rx_constraints, rx_index, rx_value):
                    valid = False
                    break
            
            if not valid or not is_valid_partial_perm(rx_constraints):
                continue
            
            # We have partial constraints on all three rotors
            # Try to extend to full permutations
            RZ = extend_perm(rz_constraints)
            if RZ is None:
                continue
            
            RY = extend_perm(ry_constraints)
            if RY is None:
                continue
                
            RX = extend_perm(rx_constraints)
            if RX is None:
                continue
            
            # Build reflector and score
            Ref = build_reflector(f1, f2)
            score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
            
            if score > best_score:
                best_score = score
                best_config = (score, RX[:], RY[:], RZ[:], Ref[:])
                
                if score >= 30:
                    # Try different reflector pairings
                    from itertools import permutations
                    others = [i for i in range(N) if i != f1 and i != f2]
                    # Sample some reflector orderings
                    import random
                    for _ in range(100):
                        random.shuffle(others)
                        Ref2 = list(range(N))
                        for i in range(0, 24, 2):
                            a, b = others[i], others[i+1]
                            Ref2[a], Ref2[b] = b, a
                        s2 = sample_score(RX, RY, RZ, Ref2, x_notch, y_notch)
                        if s2 > best_score:
                            best_score = s2
                            best_config = (s2, RX[:], RY[:], RZ[:], Ref2[:])
                
                if best_score == 35:
                    return best_config
    
    return best_config

def main():
    print("=== Constraint Propagation Solver ===\n", flush=True)
    
    start = time.time()
    best_score = 0
    best_result = None
    
    # Equality cases: which 2 of 3 self-enc positions share same fixed point
    equality_cases = [(0, 1), (0, 2), (1, 2)]
    
    fixed_pairs = list(combinations(range(N), 2))
    
    total_combos = len(fixed_pairs) * 26 * 26 * 3
    tested = 0
    
    for f1, f2 in fixed_pairs:
        for x_notch in range(N):
            for y_notch in range(N):
                for eq_case in equality_cases:
                    tested += 1
                    
                    result = constraint_solve(f1, f2, x_notch, y_notch, eq_case)
                    
                    if result and result[0] > best_score:
                        best_score = result[0]
                        best_result = (result, f1, f2, x_notch, y_notch, eq_case)
                        
                        print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_notch)},{chr_idx(y_notch)}) "
                              f"eq={eq_case}: {best_score}/35", flush=True)
                        
                        if best_score == 35:
                            RX, RY, RZ, Ref = result[1], result[2], result[3], result[4]
                            rx_str = ''.join(chr_idx(r) for r in RX)
                            ry_str = ''.join(chr_idx(r) for r in RY)
                            rz_str = ''.join(chr_idx(r) for r in RZ)
                            pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                           for i in range(N) if i < Ref[i]])
                            ref_str = '_'.join(''.join(p) for p in pairs)
                            print(f"\nSOLUTION FOUND!")
                            print(f"RX: {rx_str}")
                            print(f"RY: {ry_str}")
                            print(f"RZ: {rz_str}")
                            print(f"Ref: {pairs}")
                            print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                            return
                    
                    if tested % 50000 == 0:
                        pct = 100 * tested / total_combos
                        print(f"Progress: {tested}/{total_combos} ({pct:.1f}%) best={best_score}/35 ({time.time()-start:.1f}s)", flush=True)
        
        if time.time() - start > 1200:
            print("Time limit reached")
            break
    
    print(f"\n=== Final ({time.time()-start:.1f}s) ===")
    if best_result:
        print(f"Best: {best_score}/35")

if __name__ == "__main__":
    main()
