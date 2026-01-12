#!/usr/bin/env python3
"""
Comprehensive search for rotors AND reflector.
We know Z notch is at C from our analysis.
Try searching with various notch combinations.
"""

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

def build_plugboard(pairs):
    pb = list(range(N))
    for a, b in pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

def rotor_perm(wiring, pos):
    return [(wiring[(i + pos) % N] - pos) % N for i in range(N)]

def rotor_inv_perm(wiring, pos):
    fwd = rotor_perm(wiring, pos)
    inv = [0] * N
    for i, p in enumerate(fwd):
        inv[p] = i
    return inv

def random_reflector():
    """Generate a random involution with no fixed points (13 pairs)."""
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        a, b = letters[i], letters[i+1]
        ref[a], ref[b] = b, a
    return ref

def encrypt_sample(RX, RY, RZ, Ref, notches):
    pb = build_plugboard(sample_pb)

    x_notch, y_notch, z_notch = notches
    x_pos = idx(sample_setting[0])
    y_pos = idx(sample_setting[1])
    z_pos = idx(sample_setting[2])

    result = ""
    for c in sample_pt:
        # Rotate
        x_was_at_notch = x_pos == x_notch
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = y_pos == y_notch
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        # Forward through plugboard
        char = pb[idx(c)]

        # Forward through rotors
        char = rotor_perm(RX, x_pos)[char]
        char = rotor_perm(RY, y_pos)[char]
        char = rotor_perm(RZ, z_pos)[char]

        # Reflector
        char = Ref[char]

        # Backward through rotors
        char = rotor_inv_perm(RZ, z_pos)[char]
        char = rotor_inv_perm(RY, y_pos)[char]
        char = rotor_inv_perm(RX, x_pos)[char]

        # Backward through plugboard
        char = pb[char]

        result += chr_idx(char)

    return sum(1 for a, b in zip(result, sample_ct) if chr_idx(idx(a)) == b)

def mutate_reflector(ref):
    """Mutate reflector by swapping a pair."""
    new_ref = ref[:]
    # Find two pairs and swap their partners
    # E.g., if a<->b and c<->d, make a<->c and b<->d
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
        # Swap: a<->c, b<->d
        new_ref[a], new_ref[c] = c, a
        new_ref[b], new_ref[d] = d, b

    return new_ref

# Known Z notch at C
Z_NOTCH = idx('C')

# Try different X and Y notch positions
print("=== Comprehensive search with Z notch at C ===")

best_matches = 0
best_config = None

start_time = time.time()

for attempt in range(10):  # Multiple random starts
    # Random notches for X and Y (but Z fixed at C)
    x_notch = random.randint(0, N-1)
    y_notch = random.randint(0, N-1)
    notches = (x_notch, y_notch, Z_NOTCH)

    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)

    Ref = random_reflector()

    current_matches = encrypt_sample(RX, RY, RZ, Ref, notches)

    no_improve = 0
    while no_improve < 50000:
        # Try mutation
        mutation = random.randint(0, 4)

        if mutation == 0:
            new_RX = RX[:]
            i, j = random.sample(range(N), 2)
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_matches = encrypt_sample(new_RX, RY, RZ, Ref, notches)
            if new_matches > current_matches:
                RX = new_RX
                current_matches = new_matches
                no_improve = 0
            else:
                no_improve += 1
        elif mutation == 1:
            new_RY = RY[:]
            i, j = random.sample(range(N), 2)
            new_RY[i], new_RY[j] = new_RY[j], new_RY[i]
            new_matches = encrypt_sample(RX, new_RY, RZ, Ref, notches)
            if new_matches > current_matches:
                RY = new_RY
                current_matches = new_matches
                no_improve = 0
            else:
                no_improve += 1
        elif mutation == 2:
            new_RZ = RZ[:]
            i, j = random.sample(range(N), 2)
            new_RZ[i], new_RZ[j] = new_RZ[j], new_RZ[i]
            new_matches = encrypt_sample(RX, RY, new_RZ, Ref, notches)
            if new_matches > current_matches:
                RZ = new_RZ
                current_matches = new_matches
                no_improve = 0
            else:
                no_improve += 1
        elif mutation == 3:
            new_Ref = mutate_reflector(Ref)
            new_matches = encrypt_sample(RX, RY, RZ, new_Ref, notches)
            if new_matches > current_matches:
                Ref = new_Ref
                current_matches = new_matches
                no_improve = 0
            else:
                no_improve += 1
        else:
            # Try changing notches
            new_notches = (random.randint(0, N-1), random.randint(0, N-1), Z_NOTCH)
            new_matches = encrypt_sample(RX, RY, RZ, Ref, new_notches)
            if new_matches > current_matches:
                notches = new_notches
                current_matches = new_matches
                no_improve = 0
            else:
                no_improve += 1

        if current_matches > best_matches:
            best_matches = current_matches
            best_config = (RX[:], RY[:], RZ[:], Ref[:], notches)
            elapsed = time.time() - start_time
            print(f"  Attempt {attempt}, matches: {current_matches}/35 ({elapsed:.1f}s)")

        if current_matches == 35:
            print("*** FOUND SOLUTION! ***")
            break

    if current_matches == 35:
        break

if best_config:
    RX, RY, RZ, Ref, notches = best_config
    print(f"\nBest found: {best_matches}/35 matches")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

    # Reconstruct reflector pairs
    ref_pairs = []
    visited = set()
    for i in range(N):
        if i not in visited and Ref[i] != i:
            j = Ref[i]
            a, b = chr_idx(min(i, j)), chr_idx(max(i, j))
            ref_pairs.append((a, b))
            visited.add(i)
            visited.add(j)
    ref_pairs.sort()
    print(f"Ref: {ref_pairs}")
    print(f"Notches: X@{chr_idx(notches[0])}, Y@{chr_idx(notches[1])}, Z@{chr_idx(notches[2])}")
