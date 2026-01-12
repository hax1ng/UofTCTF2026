#!/usr/bin/env python3
"""
Search for all three rotors by scoring against sample ciphertext.
This is more direct - the correct rotors MUST produce the correct ciphertext.
"""

import string
import numpy as np
import random
import time

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

# Placeholder reflector from original code (might be correct!)
placeholder_ref = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
                   ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
                   ('V','W')]

def build_plugboard(pairs):
    pb = list(range(N))
    for a, b in pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

def build_reflector(pairs):
    ref = list(range(N))
    for a, b in pairs:
        ref[idx(a)], ref[idx(b)] = idx(b), idx(a)
    return ref

def rotor_perm(wiring, pos):
    """Get rotor permutation at given position."""
    return [(wiring[(i + pos) % N] - pos) % N for i in range(N)]

def rotor_inv_perm(wiring, pos):
    """Get inverse rotor permutation."""
    fwd = rotor_perm(wiring, pos)
    inv = [0] * N
    for i, p in enumerate(fwd):
        inv[p] = i
    return inv

def encrypt_sample(RX, RY, RZ, Ref, notches):
    """Encrypt sample and count matches."""
    pb = build_plugboard(sample_pb)
    ref = build_reflector(Ref)

    x_notch, y_notch, z_notch = notches
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    result = ""
    for c in sample_pt:
        # Rotate (odometer style)
        x_was_at_notch = x_pos == x_notch
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = y_pos == y_notch
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        # Forward through plugboard
        char = pb[idx(c)]

        # Forward through rotors X, Y, Z
        X_fwd = rotor_perm(RX, x_pos)
        Y_fwd = rotor_perm(RY, y_pos)
        Z_fwd = rotor_perm(RZ, z_pos)

        char = X_fwd[char]
        char = Y_fwd[char]
        char = Z_fwd[char]

        # Reflector
        char = ref[char]

        # Backward through rotors Z, Y, X
        Z_inv = rotor_inv_perm(RZ, z_pos)
        Y_inv = rotor_inv_perm(RY, y_pos)
        X_inv = rotor_inv_perm(RX, x_pos)

        char = Z_inv[char]
        char = Y_inv[char]
        char = X_inv[char]

        # Backward through plugboard
        char = pb[char]

        result += chr_idx(char)

    matches = sum(1 for a, b in zip(result, sample_ct) if chr_idx(idx(a)) == b)
    return result, matches

# Test with placeholders
print("Testing with placeholders from rotor_cipher.py...")
placeholder_RX = [idx(c) for c in "EKMFLGDQVZNTOWYHXUSPAIBRCJ"]
placeholder_RY = [idx(c) for c in "AJDKSIRUXBLHWTMCQGZNPYFVOE"]
placeholder_RZ = [idx(c) for c in "BDFHJLCPRTXVZNYEIWGAKMUSQO"]

result, matches = encrypt_sample(placeholder_RX, placeholder_RY, placeholder_RZ, placeholder_ref, (idx('Q'), idx('E'), idx('V')))
print(f"Expected: {sample_ct}")
print(f"Got:      {result}")
print(f"Matches: {matches}/{len(sample_ct)}")

# Now try searching with the placeholder reflector (which might be correct)
print("\n=== Searching for rotors with placeholder reflector ===")

def score(RX, RY, RZ, Ref, notches):
    _, matches = encrypt_sample(RX, RY, RZ, Ref, notches)
    return len(sample_pt) - matches  # Lower is better

# Try multiple notch combinations
notch_combos = [
    (idx('Q'), idx('E'), idx('V')),  # Original placeholders
    (idx('R'), idx('F'), idx('W')),  # One step off
]

best_score = len(sample_pt)
best_config = None

for notches in notch_combos:
    print(f"\nTrying notches: {[chr_idx(n) for n in notches]}")

    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)

    current_score = score(RX, RY, RZ, placeholder_ref, notches)
    print(f"Initial: {current_score} errors")

    start = time.time()
    no_improve = 0
    while no_improve < 100000 and time.time() - start < 60:
        # Try swapping in one of the rotors
        rotor_choice = random.randint(0, 2)
        i, j = random.sample(range(N), 2)

        if rotor_choice == 0:
            new_RX = RX[:]
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_score = score(new_RX, RY, RZ, placeholder_ref, notches)
            if new_score < current_score:
                RX = new_RX
                current_score = new_score
                no_improve = 0
            else:
                no_improve += 1
        elif rotor_choice == 1:
            new_RY = RY[:]
            new_RY[i], new_RY[j] = new_RY[j], new_RY[i]
            new_score = score(RX, new_RY, RZ, placeholder_ref, notches)
            if new_score < current_score:
                RY = new_RY
                current_score = new_score
                no_improve = 0
            else:
                no_improve += 1
        else:
            new_RZ = RZ[:]
            new_RZ[i], new_RZ[j] = new_RZ[j], new_RZ[i]
            new_score = score(RX, RY, new_RZ, placeholder_ref, notches)
            if new_score < current_score:
                RZ = new_RZ
                current_score = new_score
                no_improve = 0
            else:
                no_improve += 1

        if current_score < best_score:
            best_score = current_score
            best_config = (RX[:], RY[:], RZ[:], notches)
            print(f"  Score: {current_score} errors")

        if current_score == 0:
            print("*** FOUND SOLUTION! ***")
            break

    if current_score > 0:
        print(f"Final score: {current_score}")

if best_config:
    RX, RY, RZ, notches = best_config
    print(f"\nBest found:")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    print(f"Notches: {[chr_idx(n) for n in notches]}")
    print(f"Score: {best_score}")
