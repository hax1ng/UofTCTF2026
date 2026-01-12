#!/usr/bin/env python3
"""
Given rotors, compute the reflector from the sample encryption.
"""

import string
import re
from collections import defaultdict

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

def compute_reflector_from_inner(RX, RY, RZ, complete_perms):
    """
    Given rotors, compute reflector from an inner permutation.
    
    Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2
    Ref = R3 @ R2 @ Inner @ R2^(-1) @ R3^(-1)
    """
    # Use sample data: order XYZ, positions vary, R2=J, R3=B
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    
    reflector_candidates = []
    
    # Find groups and compute reflector from each
    groups = defaultdict(list)
    for key, perm in complete_perms.items():
        order, (r1, r2, r3) = key
        group_key = (order, r2, r3)
        groups[group_key].append((r1, perm))
    
    for gk, gd in groups.items():
        order, r2, r3 = gk
        r1_name, r2_name, r3_name = order
        
        # Compute Inner from first permutation
        r1_pos, perm = gd[0]
        R1 = rotors[r1_name]
        R1_perm = rotor_forward_perm(R1, r1_pos)
        R1_perm_inv = compute_inverse(R1_perm)
        Inner = compose(R1_perm, compose(perm, R1_perm_inv))
        
        # Inner = R2^(-1) @ R3^(-1) @ Ref @ R3 @ R2
        # Ref = R3 @ R2 @ Inner @ R2^(-1) @ R3^(-1)
        R2 = rotors[r2_name]
        R3 = rotors[r3_name]
        R2_perm = rotor_forward_perm(R2, r2)
        R3_perm = rotor_forward_perm(R3, r3)
        R2_perm_inv = compute_inverse(R2_perm)
        R3_perm_inv = compute_inverse(R3_perm)
        
        Ref = compose(R3_perm, compose(R2_perm, compose(Inner, compose(R2_perm_inv, R3_perm_inv))))
        
        # Check if Ref is a valid involution
        is_involution = all(Ref[Ref[i]] == i for i in range(N))
        fixed = [i for i in range(N) if Ref[i] == i]
        
        reflector_candidates.append((gk, Ref, is_involution, len(fixed), fixed))
    
    return reflector_candidates

def verify_encryption(RX, RY, RZ, Ref, sample_pt, sample_ct, sample_pb, sample_setting):
    """Verify by encrypting sample plaintext."""
    rotors = {'X': RX, 'Y': RY, 'Z': RZ}
    
    # Build plugboard
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    
    result = []
    order = ['X', 'Y', 'Z']
    init_pos = [idx(sample_setting[0]), idx(sample_setting[1]), idx(sample_setting[2])]
    
    for i, pt_char in enumerate(sample_pt):
        # Step rotor (simplified - only first rotor)
        r1_pos = (init_pos[0] + 1 + i) % N
        
        # Plugboard
        x = pb[idx(pt_char)]
        
        # Forward through rotors
        for j, name in enumerate(order):
            R = rotors[name]
            pos = r1_pos if j == 0 else init_pos[j]
            R_perm = rotor_forward_perm(R, pos)
            x = R_perm[x]
        
        # Reflector
        x = Ref[x]
        
        # Backward through rotors
        for j in range(len(order) - 1, -1, -1):
            name = order[j]
            R = rotors[name]
            pos = r1_pos if j == 0 else init_pos[j]
            R_perm = rotor_forward_perm(R, pos)
            R_perm_inv = compute_inverse(R_perm)
            x = R_perm_inv[x]
        
        # Plugboard
        x = pb[x]
        result.append(chr_idx(x))
    
    return ''.join(result)

def main():
    # Parse log to get sample
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()
    sample_pt = re.search(r'Sample Plaintext: ([A-Z]+)', content).group(1)
    sample_ct = re.search(r'Sample Ciphertext: ([A-Z]+)', content).group(1)
    
    sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    sample_setting = ['O', 'J', 'B']
    
    # Build complete permutations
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

    by_state = defaultdict(dict)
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
    complete_perms = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete_perms[key] = [partial[i] for i in range(N)]

    print(f"Sample PT: {sample_pt}")
    print(f"Sample CT: {sample_ct}")
    
    # Known rotors
    RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
    RY = [idx(c) for c in RY_str]
    
    # Best Z so far
    RZ_str = "DJOYICGFRVBKQWENSTMZULXHAP"
    RZ = [idx(c) for c in RZ_str]
    
    # Try different X candidates and compute reflector
    print("\n=== Computing reflectors ===")
    
    # Use random X for now
    import random
    
    for trial in range(50):
        RX = list(range(N))
        random.shuffle(RX)
        
        candidates = compute_reflector_from_inner(RX, RY, RZ, complete_perms)
        
        # Find valid involution reflectors
        valid = [(gk, ref, fixed) for gk, ref, is_inv, n_fixed, fixed in candidates 
                 if is_inv and n_fixed == 2]
        
        if valid:
            # Try each valid reflector
            for gk, ref, fixed in valid[:3]:
                result = verify_encryption(RX, RY, RZ, ref, sample_pt, sample_ct, sample_pb, sample_setting)
                matches = sum(1 for a, b in zip(result, sample_ct) if a == b)
                if matches > 5:
                    print(f"\nTrial {trial}: {matches}/35 matches")
                    print(f"  RX: {''.join(chr_idx(r) for r in RX)}")
                    print(f"  Ref fixed: {[chr_idx(f) for f in fixed]}")

if __name__ == "__main__":
    main()
