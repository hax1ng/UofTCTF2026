#!/usr/bin/env python3
"""
Analyze complete permutations from log to understand reflector structure.
"""

import re
from collections import defaultdict

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

Z_NOTCH = 2  # Z notch at C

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

def z_passes_notch(z_start, pos_in_msg):
    """Check if Z passes its notch during message up to position pos_in_msg."""
    for i in range(pos_in_msg + 1):
        z_pos = (z_start + i) % N
        if z_pos == Z_NOTCH:
            return True
    return False

def build_complete_perms():
    """Build complete permutations from log data."""
    days = parse_log()
    by_state = defaultdict(dict)

    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        r0_start = setting[0]
        z_start = setting[2] if order[0] != 'Z' else setting[0]

        pb = list(range(N))
        for a, b in day['plugboard']:
            pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

        for msg, ct in day['messages']:
            for pos_in_msg in range(len(msg)):
                # For Z-first days, check if Z passed notch
                if order[0] == 'Z' and z_passes_notch(setting[0], pos_in_msg):
                    continue  # Skip Z-corrupted data

                r0_pos = (r0_start + 1 + pos_in_msg) % N
                r1_pos = setting[1]
                r2_pos = setting[2]

                key = (order, (r0_pos, r1_pos, r2_pos))
                by_state[key][pb[idx(msg[pos_in_msg])]] = pb[idx(ct[pos_in_msg])]

    complete = {}
    for key, partial in by_state.items():
        # Complete the permutation using involution property
        to_add = {v: k for k, v in partial.items() if v not in partial}
        partial.update(to_add)
        if len(partial) == 26:
            complete[key] = [partial[i] for i in range(N)]

    return complete

print("=== Analyzing log permutations ===\n")

complete_perms = build_complete_perms()
print(f"Found {len(complete_perms)} complete permutations\n")

# Check each permutation for fixed points
total_fixed = 0
perm_fixed_counts = []

for key, perm in complete_perms.items():
    order, (r0, r1, r2) = key
    fixed_pts = [i for i in range(N) if perm[i] == i]
    perm_fixed_counts.append(len(fixed_pts))

    if fixed_pts:
        total_fixed += len(fixed_pts)
        if len(fixed_pts) > 0:  # Show some examples
            pass  # print(f"  {order}, pos=({chr_idx(r0)},{chr_idx(r1)},{chr_idx(r2)}): {len(fixed_pts)} fixed: {[chr_idx(f) for f in fixed_pts]}")

    # Also verify it's an involution
    is_involution = all(perm[perm[i]] == i for i in range(N))
    if not is_involution:
        print(f"WARNING: {key} is NOT an involution!")

print(f"Total fixed points across all permutations: {total_fixed}")
print(f"Permutations with fixed points: {sum(1 for c in perm_fixed_counts if c > 0)}/{len(perm_fixed_counts)}")
print(f"Average fixed points per perm: {total_fixed/len(complete_perms):.2f}")

# Check distribution of fixed point counts
from collections import Counter
count_dist = Counter(perm_fixed_counts)
print(f"\nFixed point count distribution:")
for count, freq in sorted(count_dist.items()):
    print(f"  {count} fixed points: {freq} perms")

# Now let's see which letters appear most as fixed points
letter_fixed_freq = defaultdict(int)
for key, perm in complete_perms.items():
    for i in range(N):
        if perm[i] == i:
            letter_fixed_freq[chr_idx(i)] += 1

print(f"\nLetter frequency as fixed point:")
for letter, freq in sorted(letter_fixed_freq.items(), key=lambda x: -x[1])[:10]:
    print(f"  {letter}: {freq}")

# Key insight: if the underlying reflector has fixed points, they should appear consistently
# Let's check if there are any letters that are ALWAYS fixed when they appear
print("\n=== Checking for consistent fixed points ===")

# For each letter, check what percentage of times it's a fixed point when it appears in a pair
letter_appearances = defaultdict(int)
letter_as_fixed = defaultdict(int)

for key, perm in complete_perms.items():
    for i in range(N):
        letter_appearances[i] += 1
        if perm[i] == i:
            letter_as_fixed[i] += 1

print(f"Letters that are fixed most often:")
for i in range(N):
    pct = letter_as_fixed[i] / letter_appearances[i] * 100
    if pct > 5:  # Show letters fixed > 5% of the time
        print(f"  {chr_idx(i)}: {letter_as_fixed[i]}/{letter_appearances[i]} = {pct:.1f}%")
