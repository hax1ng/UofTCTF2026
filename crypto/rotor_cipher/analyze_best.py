#!/usr/bin/env python3
"""
Analyze the best 31/35 solution to understand which positions are wrong.
"""

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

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

def get_positions(x_notch, y_notch, x_start, y_start, z_start, length):
    positions = []
    x_pos, y_pos, z_pos = x_start, y_start, z_start
    for _ in range(length):
        x_was = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was:
            y_was = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def encrypt_and_analyze(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)

    results = []
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        pt_char = sample_pt[i]
        expected_ct = sample_ct[i]

        c = pb[idx(pt_char)]
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        after_rotors = c  # Before reflector
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = pb[c]

        got_ct = chr_idx(c)
        match = got_ct == expected_ct
        results.append({
            'pos': i,
            'pt': pt_char,
            'expected': expected_ct,
            'got': got_ct,
            'match': match,
            'x_pos': x_pos,
            'y_pos': y_pos,
            'z_pos': z_pos,
            'after_rotors': after_rotors
        })

    return results

# Best solution from long_search.py (31/35)
RX_str = "ASWDZIFCGXTEYHKJRULPQNBMVO"
RY_str = "KNIWLTBPRGFXAOMJQZCSDHUEYV"
RZ_str = "BMLFHRVDJWOTXGNUZCIEQYPKAS"
Ref_pairs = [('A', 'G'), ('B', 'H'), ('C', 'P'), ('D', 'J'), ('E', 'K'),
             ('F', 'N'), ('I', 'Q'), ('L', 'Y'), ('M', 'X'), ('R', 'S'),
             ('T', 'U'), ('V', 'Z')]

RX = [idx(c) for c in RX_str]
RY = [idx(c) for c in RY_str]
RZ = [idx(c) for c in RZ_str]

Ref = list(range(N))
for a, b in Ref_pairs:
    Ref[idx(a)], Ref[idx(b)] = idx(b), idx(a)

# Find fixed points
fixed_points = [i for i in range(N) if Ref[i] == i]
print(f"Fixed points: {[chr_idx(f) for f in fixed_points]}")

# The notches were at F(5) and N(13) based on the output
x_notch = idx('F')
y_notch = idx('N')

results = encrypt_and_analyze(RX, RY, RZ, Ref, x_notch, y_notch)

print(f"\nAnalysis of 31/35 solution:")
print(f"X notch: {chr_idx(x_notch)}, Y notch: {chr_idx(y_notch)}")
print()

wrong_positions = []
for r in results:
    status = "✓" if r['match'] else "✗"
    if not r['match']:
        wrong_positions.append(r['pos'])
    print(f"Pos {r['pos']:2d}: {r['pt']} -> {r['expected']} (got {r['got']}) {status}  "
          f"rotors({r['x_pos']:2d},{r['y_pos']:2d},{r['z_pos']:2d}) after_rot={chr_idx(r['after_rotors'])}")

print(f"\nWrong positions: {wrong_positions}")
print(f"Self-encryption positions (should be 3, 19, 27): ", end="")
for i in [3, 19, 27]:
    status = "✓" if results[i]['match'] else "✗"
    print(f"{i}:{status} ", end="")
print()

# Check if self-encryptions hit fixed points
print("\nSelf-encryption analysis:")
for i in [3, 19, 27]:
    r = results[i]
    is_fixed = r['after_rotors'] in fixed_points
    print(f"  Pos {i}: after_rotors={chr_idx(r['after_rotors'])} -> fixed point: {is_fixed}")
