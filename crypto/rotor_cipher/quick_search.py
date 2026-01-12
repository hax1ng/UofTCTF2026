#!/usr/bin/env python3
"""Quick search test."""

import string
import random
import time

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

# Known from previous analysis
RY = [idx(c) for c in "EWJPHLXIGCNAZOMDRKFUYSVQTB"]
RZ = [idx(c) for c in "TZEOYSWVHLRAGMUDIJCPKBNXQF"]

def build_plugboard():
    pb = list(range(N))
    for a, b in sample_pb:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

def rotor_perm(wiring, pos):
    return [(wiring[(i + pos) % N] - pos) % N for i in range(N)]

def rotor_inv(wiring, pos):
    fwd = rotor_perm(wiring, pos)
    inv = [0] * N
    for i, p in enumerate(fwd): inv[p] = i
    return inv

def encrypt_char(pt_idx, RX, x, y, z, Ref, pb):
    c = pb[pt_idx]
    c = rotor_perm(RX, x)[c]
    c = rotor_perm(RY, y)[c]
    c = rotor_perm(RZ, z)[c]
    c = Ref[c]
    c = rotor_inv(RZ, z)[c]
    c = rotor_inv(RY, y)[c]
    c = rotor_inv(RX, x)[c]
    c = pb[c]
    return c

def get_states(x_notch, y_notch, z_notch=idx('C')):
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])
    states = []
    for i in range(len(sample_pt)):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        states.append((x_pos, y_pos, z_pos))
    return states

def score(RX, Ref, x_notch, y_notch):
    pb = build_plugboard()
    states = get_states(x_notch, y_notch)
    return sum(1 for i, (x, y, z) in enumerate(states)
               if encrypt_char(idx(sample_pt[i]), RX, x, y, z, Ref, pb) == idx(sample_ct[i]))

def random_reflector():
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        ref[letters[i]], ref[letters[i+1]] = letters[i+1], letters[i]
    return ref

def mutate_ref(ref):
    new = ref[:]
    pairs = [(i, new[i]) for i in range(N) if i < new[i]]
    if len(pairs) >= 2:
        (a, b), (c, d) = random.sample(pairs, 2)
        new[a], new[c] = c, a
        new[b], new[d] = d, b
    return new

print("Testing with known RY, RZ...")

# Test a few notch combinations
best = 0
for x_notch in [14, 15, 16, 25, 0]:  # Around starting position
    for y_notch in range(26):
        RX = list(range(N))
        random.shuffle(RX)
        Ref = random_reflector()

        for _ in range(1000):
            # Try RX swap
            new_RX = RX[:]
            i, j = random.sample(range(N), 2)
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            if score(new_RX, Ref, x_notch, y_notch) > score(RX, Ref, x_notch, y_notch):
                RX = new_RX

            # Try Ref swap
            new_Ref = mutate_ref(Ref)
            if score(RX, new_Ref, x_notch, y_notch) > score(RX, Ref, x_notch, y_notch):
                Ref = new_Ref

        s = score(RX, Ref, x_notch, y_notch)
        if s > best:
            best = s
            print(f"Score: {s}/35, X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}")

print(f"\nBest with known RY,RZ: {best}/35")

# Also try with random RY, RZ
print("\nComparing with random RY, RZ...")
for trial in range(5):
    RX = list(range(N)); random.shuffle(RX)
    RY2 = list(range(N)); random.shuffle(RY2)
    RZ2 = list(range(N)); random.shuffle(RZ2)
    Ref = random_reflector()
    x_notch = random.randint(0, 25)
    y_notch = random.randint(0, 25)

    # Quick optimization with random rotors
    def score2(RX, RY, RZ, Ref):
        global RY2, RZ2
        old_ry, old_rz = RY, RZ
        RY2, RZ2 = RY, RZ
        pb = build_plugboard()
        states = get_states(x_notch, y_notch)
        s = 0
        for i, (x, y, z) in enumerate(states):
            c = pb[idx(sample_pt[i])]
            c = rotor_perm(RX, x)[c]
            c = rotor_perm(RY, y)[c]
            c = rotor_perm(RZ, z)[c]
            c = Ref[c]
            c = rotor_inv(RZ, z)[c]
            c = rotor_inv(RY, y)[c]
            c = rotor_inv(RX, x)[c]
            c = pb[c]
            if c == idx(sample_ct[i]):
                s += 1
        RY2, RZ2 = old_ry, old_rz
        return s

    best2 = score2(RX, RY2, RZ2, Ref)
    for _ in range(500):
        choice = random.randint(0, 3)
        if choice == 0:
            new = RX[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if score2(new, RY2, RZ2, Ref) > best2: RX = new; best2 = score2(RX, RY2, RZ2, Ref)
        elif choice == 1:
            new = RY2[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if score2(RX, new, RZ2, Ref) > best2: RY2 = new; best2 = score2(RX, RY2, RZ2, Ref)
        elif choice == 2:
            new = RZ2[:]; i, j = random.sample(range(N), 2); new[i], new[j] = new[j], new[i]
            if score2(RX, RY2, new, Ref) > best2: RZ2 = new; best2 = score2(RX, RY2, RZ2, Ref)
        else:
            new = mutate_ref(Ref)
            if score2(RX, RY2, RZ2, new) > best2: Ref = new; best2 = score2(RX, RY2, RZ2, Ref)

    print(f"Trial {trial}: {best2}/35")
