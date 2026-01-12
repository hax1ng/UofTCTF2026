#!/usr/bin/env python3
"""
Search using the known RY and RZ from group consistency.
Search only for RX and Ref, which is much smaller space.
"""

import string
import random
import time
import itertools

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

# Known from previous analysis
RY_str = "EWJPHLXIGCNAZOMDRKFUYSVQTB"
RZ_str = "TZEOYSWVHLRAGMUDIJCPKBNXQF"
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

print(f"Using RY: {RY_str}")
print(f"Using RZ: {RZ_str}")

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
    matches = 0
    for i, (x, y, z) in enumerate(states):
        if encrypt_char(idx(sample_pt[i]), RX, x, y, z, Ref, pb) == idx(sample_ct[i]):
            matches += 1
    return matches

def random_reflector():
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        a, b = letters[i], letters[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_reflector(ref):
    new_ref = ref[:]
    pairs = []
    visited = set()
    for i in range(N):
        if i not in visited:
            j = new_ref[i]
            if i != j:
                pairs.append((i, j))
                visited.add(i)
                visited.add(j)
    if len(pairs) >= 2:
        p1, p2 = random.sample(pairs, 2)
        a, b = p1
        c, d = p2
        new_ref[a], new_ref[c] = c, a
        new_ref[b], new_ref[d] = d, b
    return new_ref

print("\n=== Searching for RX and Ref with known RY, RZ ===\n")

best_score = 0
best_config = None

start = time.time()

# Try all notch combinations
for x_notch in range(N):
    for y_notch in range(N):
        # Multiple random starts
        for trial in range(3):
            RX = list(range(N))
            random.shuffle(RX)
            Ref = random_reflector()

            current = score(RX, Ref, x_notch, y_notch)
            no_improve = 0

            while no_improve < 5000 and time.time() - start < 300:
                choice = random.randint(0, 1)
                if choice == 0:
                    new_RX = RX[:]
                    i, j = random.sample(range(N), 2)
                    new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
                    new_score = score(new_RX, Ref, x_notch, y_notch)
                    if new_score > current:
                        RX = new_RX
                        current = new_score
                        no_improve = 0
                    else:
                        no_improve += 1
                else:
                    new_Ref = mutate_reflector(Ref)
                    new_score = score(RX, new_Ref, x_notch, y_notch)
                    if new_score > current:
                        Ref = new_Ref
                        current = new_score
                        no_improve = 0
                    else:
                        no_improve += 1

                if current > best_score:
                    best_score = current
                    best_config = (RX[:], Ref[:], x_notch, y_notch)
                    print(f"Score: {current}/35, notches X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}")

                if current == 35:
                    print("*** SOLUTION! ***")
                    break

            if current == 35:
                break
        if best_score == 35:
            break
    if best_score == 35:
        break

print(f"\nBest: {best_score}/35")
if best_config:
    RX, Ref, x_notch, y_notch = best_config
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"Notches: X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}")

    # Show reflector pairs
    pairs = []
    seen = set()
    for i in range(N):
        if i not in seen and Ref[i] != i:
            pairs.append((chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i]))))
            seen.add(i)
            seen.add(Ref[i])
    pairs.sort()
    print(f"Ref: {pairs}")
