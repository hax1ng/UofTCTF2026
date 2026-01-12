#!/usr/bin/env python3
"""
Direct constraint-based search using sample.
Key insight: For fixed notch positions, we can identify which characters
have the same Inner permutation (Y and Z haven't stepped).
"""

import string
import random
import time
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = ['O', 'J', 'B']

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

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def inverse_perm(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def get_sample_states(x_notch, y_notch, z_notch=idx('C')):
    """
    Compute the rotor positions for each sample character.
    Returns list of (x_pos, y_pos, z_pos) for each character.
    """
    x_pos = idx(sample_setting[0])  # O = 14
    y_pos = idx(sample_setting[1])  # J = 9
    z_pos = idx(sample_setting[2])  # B = 1

    states = []
    for i in range(len(sample_pt)):
        # Step before encrypting
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N

        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N

        states.append((x_pos, y_pos, z_pos))

    return states

def find_clean_groups(x_notch, y_notch, z_notch=idx('C')):
    """
    Find groups of sample characters that share the same (y_pos, z_pos).
    Within each group, only X varies - the Inner permutation is the same.
    """
    states = get_sample_states(x_notch, y_notch, z_notch)

    groups = defaultdict(list)
    for i, (x, y, z) in enumerate(states):
        groups[(y, z)].append((i, x))

    return groups

def encrypt_char_with_rotors(char_idx, RX, RY, RZ, Ref, x, y, z, pb):
    """Encrypt a single character given rotor states."""
    c = pb[char_idx]

    X_fwd = rotor_perm(RX, x)
    Y_fwd = rotor_perm(RY, y)
    Z_fwd = rotor_perm(RZ, z)
    X_inv = rotor_inv(RX, x)
    Y_inv = rotor_inv(RY, y)
    Z_inv = rotor_inv(RZ, z)

    c = X_fwd[c]
    c = Y_fwd[c]
    c = Z_fwd[c]
    c = Ref[c]
    c = Z_inv[c]
    c = Y_inv[c]
    c = X_inv[c]
    c = pb[c]

    return c

def score_config(RX, RY, RZ, Ref, x_notch, y_notch, z_notch=idx('C')):
    """Score configuration against sample."""
    pb = build_plugboard()
    states = get_sample_states(x_notch, y_notch, z_notch)

    matches = 0
    for i, (x, y, z) in enumerate(states):
        pt_char = idx(sample_pt[i])
        expected_ct = idx(sample_ct[i])
        actual_ct = encrypt_char_with_rotors(pt_char, RX, RY, RZ, Ref, x, y, z, pb)
        if actual_ct == expected_ct:
            matches += 1

    return matches

def random_reflector():
    """Generate random involution with no fixed points."""
    letters = list(range(N))
    random.shuffle(letters)
    ref = list(range(N))
    for i in range(0, N, 2):
        a, b = letters[i], letters[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_reflector(ref):
    """Swap two pairs in reflector."""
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

# Analyze sample structure for different notch positions
print("=== Analyzing sample structure for various notch positions ===\n")

print("Sample starts at X=O(14), Y=J(9), Z=B(1)")
print("X steps every character. Y steps when X was at its notch. Z notch is at C(2).")
print()

# For each possible X notch, see when Y would step
for x_notch in range(N):
    groups = find_clean_groups(x_notch, y_notch=25)  # Y notch far away, so Y doesn't step much

    main_group_size = max(len(g) for g in groups.values())
    main_group_key = [k for k, g in groups.items() if len(g) == main_group_size][0]

    if main_group_size >= 10:
        print(f"X notch at {chr_idx(x_notch)}: main group ({chr_idx(main_group_key[0])},{chr_idx(main_group_key[1])}) has {main_group_size} chars")

print("\n=== Full search with simulated annealing ===\n")

# Try search
best_score = 0
best_config = None

start = time.time()
for trial in range(5):
    # Random starting point
    RX = list(range(N))
    RY = list(range(N))
    RZ = list(range(N))
    random.shuffle(RX)
    random.shuffle(RY)
    random.shuffle(RZ)
    Ref = random_reflector()
    x_notch = random.randint(0, N-1)
    y_notch = random.randint(0, N-1)

    current_score = score_config(RX, RY, RZ, Ref, x_notch, y_notch)
    temperature = 1.0

    no_improve = 0
    while no_improve < 20000 and time.time() - start < 120:
        # Pick what to mutate
        choice = random.randint(0, 5)

        if choice == 0:  # Mutate RX
            new_RX = RX[:]
            i, j = random.sample(range(N), 2)
            new_RX[i], new_RX[j] = new_RX[j], new_RX[i]
            new_score = score_config(new_RX, RY, RZ, Ref, x_notch, y_notch)
            if new_score > current_score or random.random() < temperature * 0.01:
                RX = new_RX
                if new_score > current_score:
                    current_score = new_score
                    no_improve = 0
                else:
                    no_improve += 1
            else:
                no_improve += 1
        elif choice == 1:  # Mutate RY
            new_RY = RY[:]
            i, j = random.sample(range(N), 2)
            new_RY[i], new_RY[j] = new_RY[j], new_RY[i]
            new_score = score_config(RX, new_RY, RZ, Ref, x_notch, y_notch)
            if new_score > current_score or random.random() < temperature * 0.01:
                RY = new_RY
                if new_score > current_score:
                    current_score = new_score
                    no_improve = 0
                else:
                    no_improve += 1
            else:
                no_improve += 1
        elif choice == 2:  # Mutate RZ
            new_RZ = RZ[:]
            i, j = random.sample(range(N), 2)
            new_RZ[i], new_RZ[j] = new_RZ[j], new_RZ[i]
            new_score = score_config(RX, RY, new_RZ, Ref, x_notch, y_notch)
            if new_score > current_score or random.random() < temperature * 0.01:
                RZ = new_RZ
                if new_score > current_score:
                    current_score = new_score
                    no_improve = 0
                else:
                    no_improve += 1
            else:
                no_improve += 1
        elif choice == 3:  # Mutate Ref
            new_Ref = mutate_reflector(Ref)
            new_score = score_config(RX, RY, RZ, new_Ref, x_notch, y_notch)
            if new_score > current_score or random.random() < temperature * 0.01:
                Ref = new_Ref
                if new_score > current_score:
                    current_score = new_score
                    no_improve = 0
                else:
                    no_improve += 1
            else:
                no_improve += 1
        elif choice == 4:  # Change X notch
            new_x = random.randint(0, N-1)
            new_score = score_config(RX, RY, RZ, Ref, new_x, y_notch)
            if new_score > current_score or random.random() < temperature * 0.01:
                if new_score > current_score:
                    x_notch = new_x
                    current_score = new_score
                    no_improve = 0
                else:
                    no_improve += 1
            else:
                no_improve += 1
        else:  # Change Y notch
            new_y = random.randint(0, N-1)
            new_score = score_config(RX, RY, RZ, Ref, x_notch, new_y)
            if new_score > current_score or random.random() < temperature * 0.01:
                if new_score > current_score:
                    y_notch = new_y
                    current_score = new_score
                    no_improve = 0
                else:
                    no_improve += 1
            else:
                no_improve += 1

        temperature *= 0.9999

        if current_score > best_score:
            best_score = current_score
            best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch)
            print(f"Trial {trial}, score: {current_score}/35, notches: X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}")

        if current_score == 35:
            print("*** SOLUTION FOUND! ***")
            break

    if current_score == 35:
        break

print(f"\nBest: {best_score}/35 matches")
if best_config:
    RX, RY, RZ, Ref, x_notch, y_notch = best_config
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")
    print(f"Notches: X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}, Z@C")
