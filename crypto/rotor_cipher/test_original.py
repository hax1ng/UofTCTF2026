#!/usr/bin/env python3
"""
Test using the original rotor_cipher.py code.
"""
import numpy as np
import string

N = 26
ALPHA = string.ascii_uppercase

def idx(c):
    return ord(c) - ord("A")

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
        assert all(map(lambda t : len(t) == 2 and ord(t[0]) < ord(t[1]), P))
        assert P == sorted(P)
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

# Placeholder values
RX = ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q")
RY = ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E")
RZ = ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V")
Ref = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
       ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
       ('V','W')]

sample_plaintext = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_setting = ["O", "J", "B"]
sample_plugboard = [("B", "P"), ("C", "D"), ("F", "W"), ("N", "X"), ("S", "V"), ("U", "Y")]

cipher = RotorCipher(Ref, [RX, RY, RZ], sample_plugboard, sample_setting)
ct = cipher.encrypt(sample_plaintext)
print(f"Plaintext:  {sample_plaintext}")
print(f"Ciphertext: {ct}")

# Count self-encryptions
self_enc = sum(1 for i in range(len(sample_plaintext)) if sample_plaintext[i] == ct[i])
print(f"Self-encryptions with placeholder: {self_enc}")

# Decrypt
cipher2 = RotorCipher(Ref, [RX, RY, RZ], sample_plugboard, sample_setting)
pt2 = cipher2.encrypt(ct)
print(f"Decrypted:  {pt2}")
print(f"Match: {pt2 == sample_plaintext}")

# Now let's trace through a single character manually to understand the math
print("\n=== Manual trace for position 0 (T) ===")

# Initial: X@O, Y@J, Z@B
# After stepping (X always steps): X@P, Y@J, Z@B (assuming X notch != O)
x_pos = idx('P')  # after step
y_pos = idx('J')
z_pos = idx('B')

# Build rotors at these positions
def build_rotor_perm(rotor_str, pos):
    base = [idx(c) for c in rotor_str]
    perm_matrix = np.eye(N, dtype=int)[base]
    idx_arr = (np.arange(N, dtype=int) + pos) % N
    return perm_matrix[np.ix_(idx_arr, idx_arr)].T

# Let's also compute the list-based permutation for comparison
def list_rotor_at_pos(base_str, pos, x):
    base = [idx(c) for c in base_str]
    return (base[(x + pos) % N] - pos) % N

# Check if matrix and list give same result
print("Testing matrix vs list implementation:")
for test_char in range(5):
    matrix_result = np.argmax(build_rotor_perm(RX[0], x_pos) @ np.eye(N)[test_char])
    list_result = list_rotor_at_pos(RX[0], x_pos, test_char)
    print(f"  Input {ALPHA[test_char]}: matrix={ALPHA[matrix_result]}, list={ALPHA[list_result]}, match={matrix_result==list_result}")
