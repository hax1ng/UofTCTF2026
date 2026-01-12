#!/usr/bin/env python3
"""
Verify rotor candidates by encrypting the sample and comparing.
Also try to derive Reflector from known RY, RZ, and sample data.
"""

import string
import numpy as np

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Known from Y-first groups (0 errors)
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"

# Known from Z-first groups (0 errors)
RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

class Rotor:
    def __init__(self, wiring, notch, init_pos):
        self.wiring = [idx(c) for c in wiring]
        self.notch = idx(notch) if notch else 0
        self.pos = idx(init_pos)
        self.perm = np.eye(N, dtype=int)[[self.wiring[i] for i in range(N)]]

    def rotate(self):
        was_at_notch = self.pos == self.notch
        self.pos = (self.pos + 1) % N
        return was_at_notch

    def curr_perm(self):
        idx_arr = (np.arange(N) + self.pos) % N
        return self.perm[np.ix_(idx_arr, idx_arr)].T

class Involution:
    def __init__(self, pairs):
        self.perm = np.arange(N)
        for a, b in pairs:
            ai, bi = idx(a), idx(b)
            self.perm[ai], self.perm[bi] = bi, ai
        self.perm_matrix = np.eye(N, dtype=int)[self.perm]

    def apply(self, vec):
        return self.perm_matrix.T @ vec

def encrypt_char(c, rotors, reflector, plugboard):
    """Encrypt a single character after rotors have rotated."""
    vec = np.zeros(N, dtype=int)
    vec[idx(c)] = 1

    # Plugboard forward
    vec = plugboard.apply(vec)

    # Rotors forward
    for r in rotors:
        vec = r.curr_perm() @ vec

    # Reflector
    vec = reflector.apply(vec)

    # Rotors backward
    for r in reversed(rotors):
        vec = np.linalg.inv(r.curr_perm()) @ vec

    # Plugboard backward
    vec = plugboard.apply(vec)

    return ALPHA[np.argmax(vec)]

def test_rotors(RX_str, RY_str, RZ_str, ref_pairs, x_notch, y_notch, z_notch):
    """Test a rotor configuration against the sample."""
    plugboard = Involution(sample_pb)
    reflector = Involution(ref_pairs)

    # Create rotors in XYZ order
    rotors = [
        Rotor(RX_str, x_notch, sample_setting[0]),
        Rotor(RY_str, y_notch, sample_setting[1]),
        Rotor(RZ_str, z_notch, sample_setting[2])
    ]

    result = ""
    for c in sample_pt:
        # Rotate before encryption
        for i in range(len(rotors)):
            if not rotors[i].rotate():
                break
        result += encrypt_char(c, rotors, reflector, plugboard)

    matches = sum(1 for a, b in zip(result, sample_ct) if a == b)
    return result, matches

# Try with placeholder reflector to see baseline
placeholder_ref = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
                   ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
                   ('V','W')]

# Test with placeholder X and known Y, Z
placeholder_RX = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"

print("Testing with placeholder reflector and rotors:")
result, matches = test_rotors(placeholder_RX, RY_str, RZ_str, placeholder_ref, 'Q', 'E', 'V')
print(f"Expected: {sample_ct}")
print(f"Got:      {result}")
print(f"Matches: {matches}/{len(sample_ct)}")

# Also test with our derived rotors
print("\n\nNow try to find Reflector from known rotors and sample data...")
print("For XYZ order at position (x, J, B):")
print("M = X(x)^(-1) @ Y(J)^(-1) @ Z(B)^(-1) @ Ref @ Z(B) @ Y(J) @ X(x)")
print("Given M, X, Y, Z, we can solve for Ref.")

# For the first character, X position is P (after rotating from O)
# M is the full cipher permutation at that state
# We have partial M from the sample (one pair only)

# Let's compute what Inner should be from a single sample character
pb = [0]*N
for i in range(N):
    pb[i] = i
for a, b in sample_pb:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

# First character: T -> Z
# After plugboard: T -> T (T not in plugboard), Z -> Z
# Position: X@P, Y@J, Z@B
pt_char = pb[idx(sample_pt[0])]  # After plugboard
ct_char = pb[idx(sample_ct[0])]  # After plugboard

print(f"\nFirst sample char: {sample_pt[0]}({chr_idx(pt_char)}) -> {sample_ct[0]}({chr_idx(ct_char)})")
print(f"Positions: X@{sample_setting[0]}+1=P, Y@{sample_setting[1]}, Z@{sample_setting[2]}")
