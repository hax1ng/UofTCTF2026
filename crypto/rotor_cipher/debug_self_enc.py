#!/usr/bin/env python3
"""
Debug: understand what's happening with self-encryption constraints.
"""

import random

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

SELF_ENC = [
    (3, idx('Q')),
    (19, idx('B')),
    (27, idx('E')),
]

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def get_positions(x_notch, y_notch, x_start, y_start, z_start, length):
    positions = []
    x_pos, y_pos, z_pos = x_start, y_start, z_start
    for _ in range(length):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def compute_rotor_output(RX, RY, RZ, letter, x_pos, y_pos, z_pos):
    """Compute R[letter] where R = RX @ RY @ RZ at positions."""
    c = letter
    c = rotor_at_pos(RX, x_pos, c)
    c = rotor_at_pos(RY, y_pos, c)
    c = rotor_at_pos(RZ, z_pos, c)
    return c

# Check what rotor outputs are needed at self-encrypting positions
print("=== Analyzing self-encryption positions ===\n")

x_start, y_start, z_start = idx('O'), idx('J'), idx('B')

# For a few notch combinations, see what outputs we need
print("Sample of rotor positions at self-enc locations:\n")
for x_notch in [0, 10, 20]:
    for y_notch in [0, 10, 20]:
        positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

        print(f"X_notch={chr_idx(x_notch)}, Y_notch={chr_idx(y_notch)}:")
        for pos_idx, letter in SELF_ENC:
            x_pos, y_pos, z_pos = positions[pos_idx]
            print(f"  Pos {pos_idx} ({chr_idx(letter)}): positions = ({chr_idx(x_pos)},{chr_idx(y_pos)},{chr_idx(z_pos)})")
        print()

print("=== Key insight ===")
print("For a 2-fixed-point reflector {f1, f2}:")
print("- R[Q] at pos 3 must be f1 or f2")
print("- R[B] at pos 19 must be f1 or f2")
print("- R[E] at pos 27 must be f1 or f2")
print("\nBy pigeonhole, at least 2 of the 3 R[] outputs must be equal!")
print("This is a strong constraint on the rotors.\n")

print("=== Checking random rotors ===")

matches_found = 0
for trial in range(10000):
    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)

    for x_notch in range(N):
        for y_notch in range(N):
            positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

            outputs = []
            for pos_idx, letter in SELF_ENC:
                x_pos, y_pos, z_pos = positions[pos_idx]
                output = compute_rotor_output(RX, RY, RZ, letter, x_pos, y_pos, z_pos)
                outputs.append(output)

            # Check if at least 2 outputs are the same
            if len(set(outputs)) <= 2:
                matches_found += 1
                if matches_found <= 5:
                    print(f"Found valid config {matches_found}: outputs = {[chr_idx(o) for o in outputs]}")
                    print(f"  X_notch={chr_idx(x_notch)}, Y_notch={chr_idx(y_notch)}")
                break
        else:
            continue
        break

print(f"\nFound {matches_found} valid configs out of 10000 random rotor sets")
print(f"Rate: {matches_found/10000*100:.1f}%")
