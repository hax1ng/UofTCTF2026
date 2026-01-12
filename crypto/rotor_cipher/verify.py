#!/usr/bin/env python3
"""
Verify understanding of the rotor cipher by implementing it from scratch.
"""
import numpy as np
import string

ALPHA = string.ascii_uppercase
N = 26

def idx(c):
    return ord(c) - ord('A')

def chr_idx(i):
    return chr(ord('A') + i)

class SimpleRotor:
    """Simplified rotor implementation"""
    def __init__(self, wiring, notch, init_pos):
        """
        wiring: string like "EKMFLGDQVZNTOWYHXUSPAIBRCJ" meaning A->E, B->K, etc.
        notch: letter where turnover happens
        init_pos: initial position letter
        """
        self.wiring = [idx(c) for c in wiring]  # forward mapping
        self.inverse = [0] * N
        for i, w in enumerate(self.wiring):
            self.inverse[w] = i
        self.notch = idx(notch)
        self.pos = idx(init_pos)

    def rotate(self):
        """Rotate and return whether to propagate"""
        propagate = self.pos == self.notch
        self.pos = (self.pos + 1) % N
        return propagate

    def forward(self, x):
        """Forward pass through rotor"""
        # Entry at position x, adjusted for rotor position
        entry = (x + self.pos) % N
        # Through the wiring
        exit = self.wiring[entry]
        # Adjust back for rotor position
        return (exit - self.pos) % N

    def backward(self, x):
        """Backward pass through rotor"""
        entry = (x + self.pos) % N
        exit = self.inverse[entry]
        return (exit - self.pos) % N

class SimpleReflector:
    """Reflector as an involution"""
    def __init__(self, pairs):
        """pairs: list of tuples like [('A','Y'), ...]"""
        self.mapping = list(range(N))  # identity initially
        for a, b in pairs:
            ai, bi = idx(a), idx(b)
            self.mapping[ai] = bi
            self.mapping[bi] = ai

    def reflect(self, x):
        return self.mapping[x]

class SimplePlugboard:
    """Plugboard as an involution"""
    def __init__(self, pairs):
        self.mapping = list(range(N))
        for a, b in pairs:
            ai, bi = idx(a), idx(b)
            self.mapping[ai] = bi
            self.mapping[bi] = ai

    def swap(self, x):
        return self.mapping[x]

class SimpleEnigma:
    """Simplified Enigma-like cipher"""
    def __init__(self, rotors, reflector, plugboard):
        """
        rotors: list of SimpleRotor objects [R1, R2, R3] (R1 is fast)
        reflector: SimpleReflector
        plugboard: SimplePlugboard
        """
        self.rotors = rotors
        self.reflector = reflector
        self.plugboard = plugboard

    def encrypt_char(self, c):
        x = idx(c)

        # Rotate rotors (like Enigma: before encryption)
        for i, r in enumerate(self.rotors):
            if not r.rotate():
                break

        # Plugboard
        x = self.plugboard.swap(x)

        # Forward through rotors
        for r in self.rotors:
            x = r.forward(x)

        # Reflector
        x = self.reflector.reflect(x)

        # Backward through rotors
        for r in reversed(self.rotors):
            x = r.backward(x)

        # Plugboard again
        x = self.plugboard.swap(x)

        return chr_idx(x)

    def encrypt(self, msg):
        return ''.join(self.encrypt_char(c) for c in msg)

# Test with placeholder rotors from the original code
if __name__ == "__main__":
    # Placeholder wirings
    RX_wiring = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"
    RX_notch = "Q"
    RY_wiring = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
    RY_notch = "E"
    RZ_wiring = "BDFHJLCPRTXVZNYEIWGAKMUSQO"
    RZ_notch = "V"

    ref_pairs = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
                 ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
                 ('V','W')]

    # Test with sample from the log
    sample_plugboard = [("B", "P"), ("C", "D"), ("F", "W"), ("N", "X"), ("S", "V"), ("U", "Y")]
    sample_setting = ["O", "J", "B"]  # Order is [first, second, third]

    # Create rotors in order X, Y, Z as R1, R2, R3
    # But wait, the order is specified per day!

    # For the sample in the log, it uses: RotorCipher(Ref, [RX, RY, RZ], sample_plugboard, sample_setting)
    # So order is X, Y, Z

    # Create rotors
    rx = SimpleRotor(RX_wiring, RX_notch, sample_setting[0])
    ry = SimpleRotor(RY_wiring, RY_notch, sample_setting[1])
    rz = SimpleRotor(RZ_wiring, RZ_notch, sample_setting[2])

    reflector = SimpleReflector(ref_pairs)
    plugboard = SimplePlugboard(sample_plugboard)

    enigma = SimpleEnigma([rx, ry, rz], reflector, plugboard)

    # Test encryption
    plaintext = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
    ciphertext = enigma.encrypt(plaintext)
    print(f"Plaintext:  {plaintext}")
    print(f"Ciphertext: {ciphertext}")
    print(f"Expected:   ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ")

    # Test with Day 0 data
    print("\n=== Testing Day 0 ===")

    # Day 0: rotor order ['Y', 'Z', 'X'], plugboard as shown, setting ['J', 'L', 'A']
    day0_order = ['Y', 'Z', 'X']
    day0_plugboard = [('D', 'X'), ('H', 'I'), ('J', 'S'), ('N', 'Z'), ('O', 'R'), ('P', 'Y')]
    day0_setting = ['J', 'L', 'A']

    # Create rotors in the specified order
    rotor_map = {
        'X': (RX_wiring, RX_notch),
        'Y': (RY_wiring, RY_notch),
        'Z': (RZ_wiring, RZ_notch)
    }

    def create_enigma(order, plugboard_pairs, setting):
        rotors = []
        for i, name in enumerate(order):
            wiring, notch = rotor_map[name]
            rotors.append(SimpleRotor(wiring, notch, setting[i]))
        return SimpleEnigma(rotors, reflector, SimplePlugboard(plugboard_pairs))

    enigma_d0 = create_enigma(day0_order, day0_plugboard, day0_setting)

    # Test first message from Day 0
    msg = "CXAVMP"
    ct = enigma_d0.encrypt(msg)
    print(f"Day 0, Msg 0: {msg} -> {ct} (expected: JKFZPL)")

    # Reset and try again
    enigma_d0 = create_enigma(day0_order, day0_plugboard, day0_setting)
    msg = "CXAVMP"
    ct = enigma_d0.encrypt(msg)
    print(f"Day 0, Msg 0 (reset): {msg} -> {ct} (expected: JKFZPL)")
