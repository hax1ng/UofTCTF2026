#!/usr/bin/env python3
"""
Use cross-group constraints to find the TRUE rotors.

Key insight: If we have complete permutations from different orders,
they must ALL be derivable from the same (RX, RY, RZ, Ref).

For a complete permutation M at state (order, r0, r1, r2):
M = R0(r0)^(-1) @ R1(r1)^(-1) @ R2(r2)^(-1) @ Ref @ R2(r2) @ R1(r1) @ R0(r0)

Given M and knowing two of the three rotors, we can compute constraints on the third.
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

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

Z_NOTCH = 2

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()
    days = []
    current_day = None
    for line in content.split('\n'):
        line = line.strip()
        if not line: continue
        if line[0].isdigit() and 'rotor:' in line:
            match = re.match(r"(\d+): rotor: \['([XYZ])', '([XYZ])', '([XYZ])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]", line)
            if match:
                current_day = {
                    'rotor_order': [match.group(2), match.group(3), match.group(4)],
                    'plugboard': list(re.findall(r"\('([A-Z])', '([A-Z])'\)", match.group(5))),
                    'setting': [match.group(6), match.group(7), match.group(8)],
                    'messages': []
                }
                days.append(current_day)
        elif current_day and 'msg:' in line:
            match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match: current_day['messages'].append((match.group(1), match.group(2)))
    return days

def is_z_corrupted(order, r0_start, pos_in_msg):
    if order[0] != 'Z':
        return False
    for i in range(pos_in_msg + 1):
        z_pos_before_step = (r0_start + i) % N
        if z_pos_before_step == Z_NOTCH:
            if pos_in_msg >= i:
                return True
    return False

def build_complete_perms():
    days = parse_log()
    by_state = defaultdict(dict)

    sample_pb_list = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
    pb = list(range(N))
    for a, b in sample_pb_list: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    for i in range(len(sample_pt)):
        x_pos = (idx('O') + 1 + i) % N
        key = (('X', 'Y', 'Z'), (x_pos, idx('J'), idx('B')))
        by_state[key][pb[idx(sample_pt[i])]] = pb[idx(sample_ct[i])]

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = idx(setting[0])

        pb = list(range(N))
        for a, b in day['plugboard']: pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                if is_z_corrupted(order, r0_start, pos_in_msg):
                    continue

                r0_pos = (r0_start + 1 + pos_in_msg) % N
                r1_pos = idx(setting[1])
                r2_pos = idx(setting[2])
                key = (order, (r0_pos, r1_pos, r2_pos))
                by_state[key][pb[idx(msg[pos_in_msg])]] = pb[idx(ct[pos_in_msg])]

    complete = {}
    for key, partial in by_state.items():
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]

    return complete

def derive_ref_from_xyz_perm(M, RX, RY, RZ, x, y, z):
    """
    Given M = X(x)^(-1) @ Y(y)^(-1) @ Z(z)^(-1) @ Ref @ Z(z) @ Y(y) @ X(x),
    derive what Ref must be.

    Ref = Z(z) @ Y(y) @ X(x) @ M @ X(x)^(-1) @ Y(y)^(-1) @ Z(z)^(-1)
    """
    X_perm = rotor_forward_perm(RX, x)
    Y_perm = rotor_forward_perm(RY, y)
    Z_perm = rotor_forward_perm(RZ, z)
    X_inv = compute_inverse(X_perm)
    Y_inv = compute_inverse(Y_perm)
    Z_inv = compute_inverse(Z_perm)

    # Ref = Z @ Y @ X @ M @ X^(-1) @ Y^(-1) @ Z^(-1)
    temp = compose(M, X_inv)
    temp = compose(X_perm, temp)
    temp = compose(temp, Y_inv)
    temp = compose(Y_perm, temp)
    temp = compose(temp, Z_inv)
    Ref = compose(Z_perm, temp)

    return Ref

def is_valid_reflector(Ref):
    """Check if Ref is a valid involution with 13 pairs (no fixed points)."""
    # Check involution: Ref[Ref[i]] = i
    for i in range(N):
        if Ref[Ref[i]] != i:
            return False
    # Check no fixed points
    fixed = sum(1 for i in range(N) if Ref[i] == i)
    return fixed == 0

def encrypt_sample(RX, RY, RZ, Ref, x_notch, y_notch):
    """Encrypt sample and return number of matches."""
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    result = ""
    for c in sample_pt:
        # Rotate
        x_was_at_notch = x_pos == x_notch
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = y_pos == y_notch
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        # Encrypt
        char = pb[idx(c)]
        X_fwd = rotor_forward_perm(RX, x_pos)
        Y_fwd = rotor_forward_perm(RY, y_pos)
        Z_fwd = rotor_forward_perm(RZ, z_pos)
        X_inv = compute_inverse(X_fwd)
        Y_inv = compute_inverse(Y_fwd)
        Z_inv = compute_inverse(Z_fwd)

        char = X_fwd[char]
        char = Y_fwd[char]
        char = Z_fwd[char]
        char = Ref[char]
        char = Z_inv[char]
        char = Y_inv[char]
        char = X_inv[char]
        char = pb[char]

        result += chr_idx(char)

    return sum(1 for a, b in zip(result, sample_ct) if a == b)

def search_with_derived_ref():
    """
    Search strategy:
    1. Pick an XYZ permutation and try different (RX, RY, RZ) combinations
    2. Derive Ref from the permutation
    3. Check if derived Ref is valid
    4. Verify against sample
    """
    complete_perms = build_complete_perms()

    # Get XYZ permutations
    xyz_perms = [(key, perm) for key, perm in complete_perms.items()
                 if key[0] == ('X', 'Y', 'Z')]

    print(f"XYZ permutations: {len(xyz_perms)}")

    if not xyz_perms:
        print("No complete XYZ permutations!")
        return

    # Pick first XYZ perm as reference
    ref_key, ref_perm = xyz_perms[0]
    _, (x, y, z) = ref_key
    print(f"Reference: XYZ at ({chr_idx(x)}, {chr_idx(y)}, {chr_idx(z)})")

    best_matches = 0
    best_config = None

    start = time.time()
    iterations = 0

    while time.time() - start < 300:  # 5 minutes
        iterations += 1

        # Random rotors
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)

        # Derive Ref
        Ref = derive_ref_from_xyz_perm(ref_perm, RX, RY, RZ, x, y, z)

        # Quick check: is it a valid reflector?
        if not is_valid_reflector(Ref):
            continue

        # Check against other XYZ perms
        consistent = True
        for key, perm in xyz_perms[1:5]:  # Check a few more
            _, (x2, y2, z2) = key
            Ref2 = derive_ref_from_xyz_perm(perm, RX, RY, RZ, x2, y2, z2)
            if Ref2 != Ref:
                consistent = False
                break

        if not consistent:
            continue

        # We found consistent rotors! Try different notches
        for x_notch in range(N):
            for y_notch in range(N):
                matches = encrypt_sample(RX, RY, RZ, Ref, x_notch, y_notch)

                if matches > best_matches:
                    best_matches = matches
                    best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch)
                    elapsed = time.time() - start
                    print(f"Iter {iterations} ({elapsed:.1f}s): {matches}/35 matches")

                if matches == 35:
                    print("*** SOLUTION FOUND! ***")
                    return best_config

    return best_config

if __name__ == "__main__":
    print("=== Cross-group search for TRUE rotors ===")
    result = search_with_derived_ref()

    if result:
        RX, RY, RZ, Ref, x_notch, y_notch = result
        print(f"\nBest config ({best_matches if 'best_matches' in dir() else '?'} matches):")
        print(f"RX: {''.join(chr_idx(r) for r in RX)}")
        print(f"RY: {''.join(chr_idx(r) for r in RY)}")
        print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

        # Reconstruct reflector pairs
        ref_pairs = []
        visited = set()
        for i in range(N):
            if i not in visited and Ref[i] != i:
                j = Ref[i]
                a, b = chr_idx(min(i, j)), chr_idx(max(i, j))
                ref_pairs.append((a, b))
                visited.add(i)
                visited.add(j)
        ref_pairs.sort()
        print(f"Ref: {ref_pairs}")
        print(f"X notch: {chr_idx(x_notch)}, Y notch: {chr_idx(y_notch)}, Z notch: C")
