#!/usr/bin/env python3
"""
Verify our encryption implementation matches the original.
"""

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Placeholder values from rotor_cipher.py
RX_str = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"
RY_str = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
RZ_str = "BDFHJLCPRTXVZNYEIWGAKMUSQO"
Ref_pairs = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
             ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
             ('V','W')]

# Notches from placeholder
X_notch = idx('Q')
Y_notch = idx('E')
Z_notch = idx('V')

RX = [idx(c) for c in RX_str]
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

# Build reflector
Ref = list(range(N))
for a, b in Ref_pairs:
    Ref[idx(a)], Ref[idx(b)] = idx(b), idx(a)

# Sample
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def encrypt(pt, RX, RY, RZ, Ref, pb, x_notch, y_notch, z_notch, x_start, y_start, z_start):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    result = ""
    x_pos, y_pos, z_pos = x_start, y_start, z_start

    for char in pt:
        # Step rotors BEFORE encryption
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        # Encrypt
        c = pb[idx(char)]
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

# Test with placeholder
x_start = idx(sample_setting[0])
y_start = idx(sample_setting[1])
z_start = idx(sample_setting[2])

ct = encrypt(sample_pt, RX, RY, RZ, Ref, pb, X_notch, Y_notch, Z_notch, x_start, y_start, z_start)
print(f"Plaintext:  {sample_pt}")
print(f"Our cipher: {ct}")

# Decrypt (should give back plaintext)
pt2 = encrypt(ct, RX, RY, RZ, Ref, pb, X_notch, Y_notch, Z_notch, x_start, y_start, z_start)
print(f"Decrypted:  {pt2}")
print(f"Match: {pt2 == sample_pt}")

# Now let's also run the original cipher for comparison
import subprocess
import sys

# Let's just verify our math is right by manually computing
print("\n=== Verification of rotor mechanics ===")
print(f"RX[0] (A at pos 0) = {chr_idx(rotor_at_pos(RX, 0, 0))}")
print(f"RY[0] (A at pos 0) = {chr_idx(rotor_at_pos(RY, 0, 0))}")
print(f"Ref[0] (A) = {chr_idx(Ref[0])}")

# Verify Ref is involution
is_involution = all(Ref[Ref[i]] == i for i in range(N))
print(f"Ref is involution: {is_involution}")

# Check for fixed points in Ref
fixed_pts = [chr_idx(i) for i in range(N) if Ref[i] == i]
print(f"Fixed points in Ref: {fixed_pts}")
