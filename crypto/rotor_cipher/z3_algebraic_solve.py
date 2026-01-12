#!/usr/bin/env python3
"""
Z3-based algebraic solver for Enigma-like rotor cipher.

Key insight: Use algebraic constraints from sample + log data together.
The problem is overdetermined - we just need to find the intersection.
"""

from z3 import *
import string
import re
from collections import defaultdict

N = 26
ALPHA = string.ascii_uppercase

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Sample data
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]
sample_setting = [idx('O'), idx('J'), idx('B')]  # X@O, Y@J, Z@B

# Build sample plugboard
pb_sample = list(range(N))
for a, b in sample_pb_pairs:
    pb_sample[idx(a)], pb_sample[idx(b)] = idx(b), idx(a)

# Known Z notch
Z_NOTCH = 2

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        content = f.read()
    days = []
    current_day = None
    for line in content.split('\n'):
        line = line.strip()
        if not line: continue
        if line[0].isdigit() and 'rotor:' in line:
            match = re.match(r"(\d+): rotor: \['([XYZ])', '([XYZ])', '([XYZ])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]", line)
            if match:
                current_day = {
                    'rotor_order': [match.group(2), match.group(3), match.group(4)],
                    'plugboard': list(re.findall(r"\('([A-Z])', '([A-Z])'\)", match.group(5))),
                    'setting': [idx(match.group(6)), idx(match.group(7)), idx(match.group(8))],
                    'messages': []
                }
                days.append(current_day)
        elif current_day and 'msg:' in line:
            match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match: current_day['messages'].append((match.group(1), match.group(2)))
    return days

def get_sample_positions(x_notch, y_notch):
    """Get (x,y,z) positions for each sample char given notch positions."""
    x_pos, y_pos, z_pos = sample_setting[0], sample_setting[1], sample_setting[2]
    positions = []
    for i in range(len(sample_pt)):
        x_was_at_notch = (x_pos == x_notch)
        x_pos = (x_pos + 1) % N
        if x_was_at_notch:
            y_was_at_notch = (y_pos == y_notch)
            y_pos = (y_pos + 1) % N
            if y_was_at_notch:
                z_pos = (z_pos + 1) % N
        positions.append((x_pos, y_pos, z_pos))
    return positions

def solve_with_z3(x_notch, y_notch, use_sample_only=False):
    """
    Solve for rotors using Z3 with given notch positions.
    """
    s = Solver()
    s.set("timeout", 60000)  # 60 second timeout

    # Create Z3 arrays for rotors (as functions from Int -> Int)
    RX = Function('RX', IntSort(), IntSort())
    RY = Function('RY', IntSort(), IntSort())
    RZ = Function('RZ', IntSort(), IntSort())
    Ref = Function('Ref', IntSort(), IntSort())

    # Rotor inverse functions
    RX_inv = Function('RX_inv', IntSort(), IntSort())
    RY_inv = Function('RY_inv', IntSort(), IntSort())
    RZ_inv = Function('RZ_inv', IntSort(), IntSort())

    # Constrain ranges
    for i in range(N):
        for R in [RX, RY, RZ, Ref, RX_inv, RY_inv, RZ_inv]:
            s.add(And(R(i) >= 0, R(i) < N))

    # Bijection constraints for rotors
    for i in range(N):
        for j in range(i+1, N):
            s.add(RX(i) != RX(j))
            s.add(RY(i) != RY(j))
            s.add(RZ(i) != RZ(j))
            s.add(Ref(i) != Ref(j))

    # Inverse constraints
    for i in range(N):
        s.add(RX_inv(RX(i)) == i)
        s.add(RY_inv(RY(i)) == i)
        s.add(RZ_inv(RZ(i)) == i)

    # Reflector is involution with no fixed points
    for i in range(N):
        s.add(Ref(Ref(i)) == i)  # Involution
        s.add(Ref(i) != i)       # No fixed points

    # Helper: rotor at position p
    # R_p[x] = (R_base[(x + p) % N] - p) % N
    def rotor_at_pos(R_base, pos, x):
        idx = (x + pos) % N
        return (R_base(idx) - pos + N) % N

    def rotor_inv_at_pos(R_inv, pos, x):
        # R_p_inv[x] = (R_base_inv[(x + p) % N] - p) % N
        idx = (x + pos) % N
        return (R_inv(idx) - pos + N) % N

    # Sample encryption constraints
    positions = get_sample_positions(x_notch, y_notch)

    for i in range(len(sample_pt)):
        x_pos, y_pos, z_pos = positions[i]

        pt_idx = idx(sample_pt[i])
        ct_idx = idx(sample_ct[i])

        # Apply plugboard
        a = pb_sample[pt_idx]
        h = pb_sample[ct_idx]

        # Encryption: X -> Y -> Z -> Ref -> Z_inv -> Y_inv -> X_inv
        # c = X(x_pos)[a]
        # c = Y(y_pos)[c]
        # c = Z(z_pos)[c]
        # c = Ref[c]
        # c = Z_inv(z_pos)[c]
        # c = Y_inv(y_pos)[c]
        # c = X_inv(x_pos)[c]
        # c should equal h

        # We need to encode this constraint
        # Due to Z3 limitations with function composition, use intermediate variables
        c1 = Int(f'c1_{i}')
        c2 = Int(f'c2_{i}')
        c3 = Int(f'c3_{i}')
        c4 = Int(f'c4_{i}')
        c5 = Int(f'c5_{i}')
        c6 = Int(f'c6_{i}')
        c7 = Int(f'c7_{i}')

        s.add(c1 == rotor_at_pos(RX, x_pos, a))
        s.add(c2 == rotor_at_pos(RY, y_pos, c1))
        s.add(c3 == rotor_at_pos(RZ, z_pos, c2))
        s.add(c4 == Ref(c3))
        s.add(c5 == rotor_inv_at_pos(RZ_inv, z_pos, c4))
        s.add(c6 == rotor_inv_at_pos(RY_inv, y_pos, c5))
        s.add(c7 == rotor_inv_at_pos(RX_inv, x_pos, c6))
        s.add(c7 == h)

    print(f"  Solving with {len(sample_pt)} sample constraints...")

    result = s.check()
    if result == sat:
        m = s.model()

        # Extract rotor wirings
        rx = [m.evaluate(RX(i)).as_long() for i in range(N)]
        ry = [m.evaluate(RY(i)).as_long() for i in range(N)]
        rz = [m.evaluate(RZ(i)).as_long() for i in range(N)]
        ref = [m.evaluate(Ref(i)).as_long() for i in range(N)]

        return rx, ry, rz, ref
    else:
        return None

def verify_sample(rx, ry, rz, ref, x_notch, y_notch):
    """Verify solution against sample."""
    positions = get_sample_positions(x_notch, y_notch)

    def inverse(p):
        inv = [0] * N
        for i, v in enumerate(p): inv[v] = i
        return inv

    rx_inv = inverse(rx)
    ry_inv = inverse(ry)
    rz_inv = inverse(rz)

    def rotor_at_pos(base, pos, x):
        return (base[(x + pos) % N] - pos) % N

    def rotor_inv_at_pos(inv, pos, x):
        return (inv[(x + pos) % N] - pos) % N

    matches = 0
    for i in range(len(sample_pt)):
        x_pos, y_pos, z_pos = positions[i]

        c = pb_sample[idx(sample_pt[i])]
        c = rotor_at_pos(rx, x_pos, c)
        c = rotor_at_pos(ry, y_pos, c)
        c = rotor_at_pos(rz, z_pos, c)
        c = ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = pb_sample[c]

        if c == idx(sample_ct[i]):
            matches += 1

    return matches

def format_flag(rx, ry, rz, ref):
    """Format the flag."""
    rx_str = ''.join(chr_idx(r) for r in rx)
    ry_str = ''.join(chr_idx(r) for r in ry)
    rz_str = ''.join(chr_idx(r) for r in rz)

    # Format reflector as sorted pairs
    pairs = []
    for i in range(N):
        j = ref[i]
        if i < j:
            pairs.append((chr_idx(i), chr_idx(j)))
    pairs.sort()
    ref_str = '_'.join(''.join(p) for p in pairs)

    return f"uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}"

def main():
    print("=== Z3 Algebraic Solver ===\n")

    # Try different notch combinations
    # Based on analysis, X notch affects when Y steps during sample

    # With X starting at O (14), X positions before stepping are:
    # O, P, Q, ..., Z, A, B, ..., N (for chars 0-25)
    # O, P, Q, ..., W (for chars 26-34)
    # So any x_notch will be hit at least once

    promising_notches = []

    # Prioritize notches where Y steps cleanly (once or twice at predictable points)
    for x_notch in range(N):
        for y_notch in range(N):
            positions = get_sample_positions(x_notch, y_notch)
            yz_groups = defaultdict(int)
            for x, y, z in positions:
                yz_groups[(y, z)] += 1

            # Prefer cases with fewer Inner groups (simpler constraint structure)
            n_groups = len(yz_groups)
            max_group = max(yz_groups.values())

            if n_groups <= 3 and max_group >= 15:
                promising_notches.append((x_notch, y_notch, n_groups, max_group))

    promising_notches.sort(key=lambda x: (x[2], -x[3]))

    print(f"Trying {len(promising_notches)} promising notch combinations...\n")

    for x_n, y_n, n_groups, max_group in promising_notches[:10]:
        print(f"X@{chr_idx(x_n)}, Y@{chr_idx(y_n)} ({n_groups} groups, max={max_group}):")

        result = solve_with_z3(x_n, y_n)

        if result:
            rx, ry, rz, ref = result
            matches = verify_sample(rx, ry, rz, ref, x_n, y_n)
            print(f"  Found solution! Verifies {matches}/35 matches")

            if matches == 35:
                print(f"\n*** CORRECT SOLUTION ***")
                print(f"RX: {''.join(chr_idx(r) for r in rx)}")
                print(f"RY: {''.join(chr_idx(r) for r in ry)}")
                print(f"RZ: {''.join(chr_idx(r) for r in rz)}")
                pairs = sorted([(chr_idx(min(i, ref[i])), chr_idx(max(i, ref[i])))
                              for i in range(N) if i < ref[i]])
                print(f"Ref: {pairs}")
                print(f"Notches: X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, Z@C")
                print(f"\nFlag: {format_flag(rx, ry, rz, ref)}")
                return
        else:
            print(f"  No solution found")

    print("\nNo valid solution found in searched space.")

if __name__ == "__main__":
    main()
