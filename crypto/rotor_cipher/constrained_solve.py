#!/usr/bin/env python3
"""
Use self-encryption constraints to narrow the search space.

Key insight: For a letter L to self-encrypt at position p, the rotor composition
R_p must map L to a fixed point of the reflector.

At position 3: R_3[Q] ∈ {f1, f2}
At position 19: R_19[B] ∈ {f1, f2}
At position 27: R_27[E] ∈ {f1, f2}

where f1, f2 are the reflector's fixed points.
"""

import random
import time
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb = list(range(N))
for a, b in sample_pb_pairs:
    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

# Self-encrypting positions and their core letters
SELF_ENC = [
    (3, idx('Q')),   # Position 3: Q→Q, pb[Q]=Q
    (19, idx('B')),  # Position 19: P→P, pb[P]=B
    (27, idx('E')),  # Position 27: E→E, pb[E]=E
]

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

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

def check_self_enc_constraint(RX, RY, RZ, f1, f2, x_notch, y_notch):
    """Check if rotors satisfy self-encryption constraints."""
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

    for pos_idx, letter in SELF_ENC:
        x_pos, y_pos, z_pos = positions[pos_idx]

        # Compute R[letter] where R = RX @ RY @ RZ at current positions
        c = letter
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)

        # c must be one of the fixed points
        if c != f1 and c != f2:
            return False

    return True

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)

    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        c = pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = pb[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

def make_reflector_2fixed(f1, f2):
    """Create reflector with fixed points at f1 and f2."""
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))  # Start with identity
    for i in range(0, 24, 2):
        a, b = others[i], others[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_ref_2fixed(ref, f1, f2):
    """Mutate reflector while keeping f1, f2 as fixed points."""
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

def random_perm():
    p = list(range(N))
    random.shuffle(p)
    return p

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

print("=== Constrained Solver ===\n")
print(f"Self-encryptions at: pos 3 (Q), pos 19 (B), pos 27 (E)\n")

best_score = 0
best_config = None
start = time.time()

# Try all pairs of fixed points
for f1 in range(N):
    for f2 in range(f1+1, N):
        if time.time() - start > 300:
            break

        # For each pair, search for rotors that satisfy constraints
        for _ in range(50):  # 50 random starts per fixed point pair
            RX = random_perm()
            RY = random_perm()
            RZ = random_perm()

            # Quick search for notches and rotors that satisfy self-enc constraints
            found_valid = False
            for x_notch in range(N):
                for y_notch in range(N):
                    if check_self_enc_constraint(RX, RY, RZ, f1, f2, x_notch, y_notch):
                        found_valid = True

                        Ref = make_reflector_2fixed(f1, f2)
                        score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)

                        # Hill climb
                        no_improve = 0
                        while no_improve < 1000:
                            choice = random.random()

                            if choice < 0.35:
                                new_RX = mutate_perm(RX)
                                if check_self_enc_constraint(new_RX, RY, RZ, f1, f2, x_notch, y_notch):
                                    new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                                    if new_score >= score:
                                        RX = new_RX
                                        no_improve = 0 if new_score > score else no_improve + 1
                                        score = new_score
                                    else:
                                        no_improve += 1
                                else:
                                    no_improve += 1
                            elif choice < 0.55:
                                new_RY = mutate_perm(RY)
                                if check_self_enc_constraint(RX, new_RY, RZ, f1, f2, x_notch, y_notch):
                                    new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                                    if new_score >= score:
                                        RY = new_RY
                                        no_improve = 0 if new_score > score else no_improve + 1
                                        score = new_score
                                    else:
                                        no_improve += 1
                                else:
                                    no_improve += 1
                            elif choice < 0.75:
                                new_RZ = mutate_perm(RZ)
                                if check_self_enc_constraint(RX, RY, new_RZ, f1, f2, x_notch, y_notch):
                                    new_score = sample_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                                    if new_score >= score:
                                        RZ = new_RZ
                                        no_improve = 0 if new_score > score else no_improve + 1
                                        score = new_score
                                    else:
                                        no_improve += 1
                                else:
                                    no_improve += 1
                            else:
                                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                                new_score = sample_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                                if new_score >= score:
                                    Ref = new_Ref
                                    no_improve = 0 if new_score > score else no_improve + 1
                                    score = new_score
                                else:
                                    no_improve += 1

                            if score == 35:
                                break

                        if score > best_score:
                            best_score = score
                            best_config = (RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
                            print(f"New best: {score}/35 at X@{chr_idx(x_notch)}, Y@{chr_idx(y_notch)}, fixed=({chr_idx(f1)},{chr_idx(f2)})")

                        if score == 35:
                            break
                if best_score == 35:
                    break
            if best_score == 35:
                break
        if best_score == 35:
            break
    if best_score == 35:
        break

print(f"\n=== Final result ({time.time()-start:.1f}s) ===")
if best_config:
    RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_config
    print(f"Best: {best_score}/35")
    print(f"RX: {''.join(chr_idx(r) for r in RX)}")
    print(f"RY: {''.join(chr_idx(r) for r in RY)}")
    print(f"RZ: {''.join(chr_idx(r) for r in RZ)}")

    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                   for i in range(N) if i < Ref[i]])
    print(f"Ref pairs (12): {pairs}")
    print(f"Fixed points: ({chr_idx(f1)}, {chr_idx(f2)})")
    print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}")

    if best_score == 35:
        ref_str = '_'.join(''.join(p) for p in pairs)
        rx_str = ''.join(chr_idx(r) for r in RX)
        ry_str = ''.join(chr_idx(r) for r in RY)
        rz_str = ''.join(chr_idx(r) for r in RZ)
        print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
