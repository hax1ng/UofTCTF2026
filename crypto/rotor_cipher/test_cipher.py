#!/usr/bin/env python3
"""
Test the cipher model by encrypting with placeholder rotors.
"""

import numpy as np
import string

ALPHA = string.ascii_uppercase
N = 26

def idx(c):
    return ord(c) - ord("A")

# Placeholder rotors
RX = ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q")
RY = ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E")
RZ = ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V")
Ref = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
       ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
       ('V','W')]

class Rotor:
    def __init__(self, R, init_pos):
        rotor_perm, turn_notch = R
        rotor_perm = list(map(idx, rotor_perm))
        self.rotor_perm = np.eye(N, dtype=int)[rotor_perm]
        self.turn_notch = idx(turn_notch)
        self.pos = idx(init_pos)

    def rotate(self):
        propagate = self.pos == self.turn_notch
        self.pos = (self.pos + 1) % N
        return propagate

    def curr_perm(self):
        index = (np.arange(N, dtype=int) + self.pos) % N
        return self.rotor_perm[np.ix_(index, index)].T

class Involution:
    def __init__(self, P):
        involution_perm = np.arange(N, dtype=int)
        for u, v in P:
            u = idx(u)
            v = idx(v)
            involution_perm[u], involution_perm[v] = involution_perm[v], involution_perm[u]
        self.involution_perm = np.eye(N, dtype=int)[involution_perm]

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
            for i in range(len(self.rotors) - 1, -1, -1):
                vec = np.linalg.inv(self.rotors[i].curr_perm()) @ vec
            vec = self.plugboard.perm() @ vec
            t += ALPHA[np.argmax(vec)]
        return t

def main():
    sample_plaintext = "The quick brown fox jumps over the lazy dog"
    sample_plaintext = sample_plaintext.upper().replace(" ", "")
    sample_setting = ["O", "J", "B"]
    sample_plugboard = [("B", "P"), ("C", "D"), ("F", "W"), ("N", "X"), ("S", "V"), ("U", "Y")]

    cipher = RotorCipher(Ref, [RX, RY, RZ], sample_plugboard, sample_setting)
    ciphertext = cipher.encrypt(sample_plaintext)

    print(f"Plaintext:  {sample_plaintext}")
    print(f"Ciphertext: {ciphertext}")

    # Compare with expected from log
    expected = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXPXRN"
    print(f"Expected:   {expected}")
    print(f"Match: {ciphertext == expected}")

    if ciphertext != expected:
        print("\nPlaceholder rotors are INCORRECT - need to find real rotors!")

        # Count differences
        diffs = sum(1 for a, b in zip(ciphertext, expected) if a != b)
        print(f"Differences: {diffs}/{len(expected)}")

if __name__ == "__main__":
    main()
