#!/usr/bin/env python3
"""Debug a single log entry to verify our encryption matches."""

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Test with the placeholder rotors
RX_str = "EKMFLGDQVZNTOWYHXUSPAIBRCJ"
RY_str = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
RZ_str = "BDFHJLCPRTXVZNYEIWGAKMUSQO"

RX = [idx(c) for c in RX_str]
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

x_notch = idx('Q')
y_notch = idx('E')
z_notch = idx('V')

# Placeholder reflector (13 pairs = no fixed points)
Ref_pairs = [('A','Y'), ('B','R'), ('C','U'), ('D','H'), ('E','Q'), ('F','S'),
             ('G','L'), ('I','P'), ('J','X'), ('K','N'), ('M','O'), ('T','Z'),
             ('V','W')]
Ref = list(range(N))
for a, b in Ref_pairs:
    Ref[idx(a)], Ref[idx(b)] = idx(b), idx(a)

print("Testing with placeholder rotors (should NOT match the actual log)")

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def create_plugboard(pairs):
    pb = list(range(N))
    for a, b in pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

# Day 0 settings from log:
# 0: rotor: ['Y', 'Z', 'X'], plugboard: [('D', 'X'), ('H', 'I'), ('J', 'S'), ('N', 'Z'), ('O', 'R'), ('P', 'Y')] setting: ['J', 'L', 'A']
# 0: msg: CXAVMP ct: JKFZPL

order = ['Y', 'Z', 'X']
pb_pairs = [('D', 'X'), ('H', 'I'), ('J', 'S'), ('N', 'Z'), ('O', 'R'), ('P', 'Y')]
settings = ['J', 'L', 'A']
pt = "CXAVMP"
expected_ct = "JKFZPL"

pb = create_plugboard(pb_pairs)

# Map rotors according to order
rotor_map = {'X': (RX, inverse(RX), x_notch),
             'Y': (RY, inverse(RY), y_notch),
             'Z': (RZ, inverse(RZ), z_notch)}

r1, ri1, n1 = rotor_map[order[0]]  # First rotor (Y)
r2, ri2, n2 = rotor_map[order[1]]  # Second rotor (Z)
r3, ri3, n3 = rotor_map[order[2]]  # Third rotor (X)

notches = [n1, n2]  # Notches for first two rotors
starts = [idx(s) for s in settings]

print(f"Order: {order}")
print(f"Settings: {settings} = {starts}")
print(f"Notches: {[chr_idx(n) for n in [n1, n2, n3]]}")
print(f"First two notches: {[chr_idx(n) for n in notches]}")

# Get positions for 6 characters
def get_positions(notches, starts, length):
    positions = []
    pos = list(starts)
    for step in range(length):
        was1 = (pos[0] == notches[0])
        pos[0] = (pos[0] + 1) % N
        if was1:
            was2 = (pos[1] == notches[1])
            pos[1] = (pos[1] + 1) % N
            if was2:
                pos[2] = (pos[2] + 1) % N
        positions.append(tuple(pos))
        print(f"  Step {step}: was1={was1}, pos after rotation = {[chr_idx(p) for p in pos]}")
    return positions

print("\nPosition evolution:")
positions = get_positions(notches, starts, 6)

print("\nEncryption:")
result = ""
for i, pos in enumerate(positions):
    p1, p2, p3 = pos
    c = idx(pt[i])
    print(f"  Char {i}: {pt[i]} (idx={c})")
    c = pb[c]
    print(f"    After pb: {chr_idx(c)}")
    c = rotor_at_pos(r1, p1, c)
    print(f"    After r1@{chr_idx(p1)}: {chr_idx(c)}")
    c = rotor_at_pos(r2, p2, c)
    print(f"    After r2@{chr_idx(p2)}: {chr_idx(c)}")
    c = rotor_at_pos(r3, p3, c)
    print(f"    After r3@{chr_idx(p3)}: {chr_idx(c)}")
    c = Ref[c]
    print(f"    After Ref: {chr_idx(c)}")
    c = rotor_inv_at_pos(ri3, p3, c)
    print(f"    After ri3: {chr_idx(c)}")
    c = rotor_inv_at_pos(ri2, p2, c)
    print(f"    After ri2: {chr_idx(c)}")
    c = rotor_inv_at_pos(ri1, p1, c)
    print(f"    After ri1: {chr_idx(c)}")
    c = pb[c]
    print(f"    After pb: {chr_idx(c)}")
    result += chr_idx(c)

print(f"\nResult: {result}")
print(f"Expected: {expected_ct}")
print(f"Match: {result == expected_ct}")
