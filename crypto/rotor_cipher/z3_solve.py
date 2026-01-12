#!/usr/bin/env python3
"""
Z3-based solver for Rotor Cipher - simplified approach.

Instead of full Z3 encoding (too slow), use Z3 for constraint checking
with enumeration of discrete parameters.
"""

import time
import re
from itertools import combinations, permutations

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]  # 14, 9, 1

# Self-encryption positions and inputs (after plugboard)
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

def derive_constraints(f1, f2, x_notch, y_notch, eq_case):
    """
    Derive rotor constraints from self-encryption.
    Returns (rx_constraints, ry_constraints, rz_constraints) or None if conflict.
    Each constraint dict maps index -> value.
    """
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    se_positions = [positions[p] for p in SELF_ENC_POS]
    
    # Determine targets
    i, j = eq_case
    k = 3 - i - j
    targets = [None, None, None]
    targets[i] = f1
    targets[j] = f1
    targets[k] = f2
    
    # For each self-encryption, we have:
    # RZ[(b + z) % N] = (f + z) % N
    # RY[(a + y) % N] = (b + y) % N
    # RX[(L + x) % N] = (a + x) % N
    
    # But we don't know a and b! We need to enumerate.
    # However, we can derive some structural constraints.
    
    # Let's compute the RZ constraints for each possible b value
    # b values are constrained by the equation relationships
    
    return positions, se_positions, targets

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

def check_self_enc(RX, RY, RZ, positions, f1, f2):
    """Check if self-encryption constraints are satisfied."""
    for i, pos_idx in enumerate(SELF_ENC_POS):
        p1, p2, p3 = positions[pos_idx]
        L = SELF_ENC_INPUTS[i]
        c = rotor_at_pos(RX, p1, L)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        if c != f1 and c != f2:
            return False
    return True

def build_reflector_2fixed(f1, f2, pairing=None):
    """Build reflector with 2 fixed points."""
    others = [i for i in range(N) if i != f1 and i != f2]
    ref = list(range(N))
    if pairing:
        for i in range(12):
            a, b = others[pairing[2*i]], others[pairing[2*i+1]]
            ref[a], ref[b] = b, a
    else:
        for i in range(12):
            a, b = others[2*i], others[2*i+1]
            ref[a], ref[b] = b, a
    return ref

def main():
    print("=== Algebraic Constraint Solver ===\n", flush=True)
    
    start = time.time()
    
    # Let's analyze the self-encryption more carefully
    print("Self-encryption analysis:")
    print(f"Positions: {SELF_ENC_POS}")
    print(f"Inputs (after plugboard): {[chr_idx(i) for i in SELF_ENC_INPUTS]}")
    
    # For notches (0, 0), compute positions
    for x_notch in range(N):
        for y_notch in range(N):
            positions = get_positions([x_notch, y_notch], sample_settings, 35)
            se_pos = [positions[p] for p in SELF_ENC_POS]
            
            # Check if any z positions are the same
            z_vals = [p[2] for p in se_pos]
            if len(z_vals) != len(set(z_vals)):
                # Duplicate z positions - interesting!
                pass
            
            # Check if any pair has same z position
            if z_vals[0] == z_vals[1] or z_vals[0] == z_vals[2] or z_vals[1] == z_vals[2]:
                print(f"notch=({chr_idx(x_notch)},{chr_idx(y_notch)}): z_positions={z_vals}")
                
    print("\nSearching for solution...\n", flush=True)

if __name__ == "__main__":
    main()
