#!/usr/bin/env python3
"""
Analyze how different notch positions affect sample encryption.
"""

import string

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_setting = ['O', 'J', 'B']

def get_sample_states(x_notch, y_notch, z_notch=idx('C')):
    """Compute (x, y, z) positions for each sample character."""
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

print("=== Sample state analysis for different X notch positions ===\n")
print(f"Sample length: {len(sample_pt)} characters")
print(f"Initial setting: X@{sample_setting[0]}, Y@{sample_setting[1]}, Z@{sample_setting[2]}")
print()

# For each X notch, show how Y position changes
for x_notch in range(N):
    # Use Y notch far away so Y doesn't trigger Z
    states = get_sample_states(x_notch, y_notch=25)

    # Group by (y, z)
    groups = {}
    for i, (x, y, z) in enumerate(states):
        key = (y, z)
        if key not in groups:
            groups[key] = []
        groups[key].append(i)

    if len(groups) > 1:
        print(f"X notch at {chr_idx(x_notch)} ({x_notch}):")
        for (y, z), chars in sorted(groups.items()):
            print(f"  Y@{chr_idx(y)}, Z@{chr_idx(z)}: chars {min(chars)}-{max(chars)} ({len(chars)} chars)")
        print()

# Find X notch that gives the best split
print("\n=== Testing X notch = O (14) ===")
states = get_sample_states(x_notch=14, y_notch=25)
groups = {}
for i, (x, y, z) in enumerate(states):
    key = (y, z)
    if key not in groups:
        groups[key] = []
    groups[key].append(i)

for (y, z), chars in sorted(groups.items()):
    print(f"Y@{chr_idx(y)}, Z@{chr_idx(z)}: {len(chars)} chars")
    print(f"  Char indices: {chars}")
    x_positions = [states[i][0] for i in chars]
    print(f"  X positions: {[chr_idx(p) for p in x_positions]}")
