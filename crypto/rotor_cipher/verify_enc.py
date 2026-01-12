#!/usr/bin/env python3
"""
Verify our encryption implementation matches the challenge.
"""

import numpy as np
import string

N = 26
ALPHA = string.ascii_uppercase

def idx(c):
    return ord(c) - ord("A")

def chr_idx(i):
    return chr(ord("A") + i)

# Original cipher implementation (from rotor_cipher.py)
class Rotor:
    def __init__(self, R, init_pos):
        rotor_perm, turn_notch = R
        assert sorted(rotor_perm) == list(ALPHA)
        rotor_perm = list(map(idx, rotor_perm))
        self.rotor_perm = np.eye(N, dtype=int)[rotor_perm]
        self.turn_notch = idx(turn_notch)
        assert init_pos in ALPHA
        self.pos = idx(init_pos)
    
    def rotate(self):
        propagate = self.pos == self.turn_notch
        self.pos = (self.pos + 1) % N
        return propagate
    
    def curr_perm(self):
        idx_arr = (np.arange(N, dtype=int) + self.pos) % N
        return self.rotor_perm[np.ix_(idx_arr, idx_arr)].T

class Involution:
    def __init__(self, P):
        involution_perm = np.arange(N, dtype=int)
        for u,v in P:
            u = idx(u)
            v = idx(v)
            involution_perm[u], involution_perm[v] = involution_perm[v], involution_perm[u]
        self.involution_perm = np.eye(N, dtype=int)[involution_perm]
        assert (self.involution_perm @ self.involution_perm == np.eye(N, dtype=int)).all()
    
    def perm(self):
        return self.involution_perm.T

class RotorCipher:
    def __init__(self, Ref, R, P, R0):
        self.plugboard = Involution(P)
        self.rotors = [Rotor(*r_r0) for r_r0 in zip(R, R0)]
        self.reflector = Involution(Ref)
    
    def encrypt(self, s):
        t = ""
        for c in s:
            for i in range(len(self.rotors)):
                if not self.rotors[i].rotate():
                    break
            vec = np.zeros(N, dtype=int)
            vec[ALPHA.index(c)] = 1
            vec = self.plugboard.perm() @ vec
            for i in range(len(self.rotors)):
                vec = self.rotors[i].curr_perm() @ vec
            vec = self.reflector.perm() @ vec
            for i in range(len(self.rotors)-1, -1, -1):
                vec = np.linalg.inv(self.rotors[i].curr_perm()) @ vec
            vec = self.plugboard.perm() @ vec
            t += ALPHA[np.argmax(vec)]
        return t

# Our implementation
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

def our_encrypt(pt, RX, RY, RZ, Ref, x_notch, y_notch, pb, x_start, y_start, z_start):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, len(pt))
    result = ""
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(pt[i])]
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = pb[c]
        result += chr_idx(c)
    return result

# Test with placeholder values
RX_str = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"
RY_str = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
RZ_str = "BDFHJLCPRTXVZNYEIWGAKMUSQO"
Ref_pairs = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
             ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
             ('V','W')]

RX = [idx(c) for c in RX_str]
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

Ref_list = list(range(N))
for a, b in Ref_pairs:
    Ref_list[idx(a)], Ref_list[idx(b)] = idx(b), idx(a)

sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"

# Test original cipher
RX_orig = (RX_str, "Q")
RY_orig = (RY_str, "E")
RZ_orig = (RZ_str, "V")

cipher = RotorCipher(Ref_pairs, [RX_orig, RY_orig, RZ_orig], sample_pb_pairs, ["O", "J", "B"])
orig_ct = cipher.encrypt(sample_pt)
print(f"Original cipher: {orig_ct}")

# Test our implementation
x_notch = idx("Q")  # RX notch
y_notch = idx("E")  # RY notch
x_start = idx("O")
y_start = idx("J")
z_start = idx("B")

our_ct = our_encrypt(sample_pt, RX, RY, RZ, Ref_list, x_notch, y_notch, pb, x_start, y_start, z_start)
print(f"Our cipher:      {our_ct}")
print(f"Match: {orig_ct == our_ct}")

# Character by character comparison
print("\nCharacter comparison:")
for i in range(len(sample_pt)):
    match = "✓" if orig_ct[i] == our_ct[i] else "✗"
    print(f"  {i:2d}: {sample_pt[i]} -> orig:{orig_ct[i]} our:{our_ct[i]} {match}")
