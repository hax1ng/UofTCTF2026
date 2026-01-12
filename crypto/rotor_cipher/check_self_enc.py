#!/usr/bin/env python3
"""
Check for self-encryptions in both sample and log data.
"""

import re

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# Sample
sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

pb_sample = list(range(N))
for a, b in sample_pb_pairs:
    pb_sample[idx(a)], pb_sample[idx(b)] = idx(b), idx(a)

print("=== Sample self-encryptions ===")
for i in range(len(sample_pt)):
    if sample_pt[i] == sample_ct[i]:
        pt_char = sample_pt[i]
        pb_pt = chr_idx(pb_sample[idx(pt_char)])
        print(f"Position {i}: {pt_char}→{pt_char}, pb[{pt_char}]={pb_pt}, core must map {pb_pt}→{pb_pt}")

print("\n=== Log self-encryptions ===")

with open('rotor_cipher.log', 'r') as f:
    content = f.read()

log_self_enc = []
current_day = None

for line in content.split('\n'):
    line = line.strip()
    if not line:
        continue

    if line[0].isdigit() and 'rotor:' in line:
        match = re.match(r"(\d+): rotor: \['([XYZ])', '([XYZ])', '([XYZ])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]", line)
        if match:
            current_day = {
                'day': match.group(1),
                'order': [match.group(2), match.group(3), match.group(4)],
                'plugboard': list(re.findall(r"\('([A-Z])', '([A-Z])'\)", match.group(5))),
                'setting': [match.group(6), match.group(7), match.group(8)]
            }
    elif current_day and 'msg:' in line:
        match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
        if match:
            msg, ct = match.group(1), match.group(2)

            # Build plugboard for this day
            pb = list(range(N))
            for a, b in current_day['plugboard']:
                pb[idx(a)], pb[idx(b)] = idx(b), idx(a)

            # Check each character
            for pos in range(len(msg)):
                if msg[pos] == ct[pos]:
                    pb_pt = chr_idx(pb[idx(msg[pos])])
                    log_self_enc.append({
                        'day': current_day['day'],
                        'order': current_day['order'],
                        'setting': current_day['setting'],
                        'pos': pos,
                        'char': msg[pos],
                        'pb_char': pb_pt
                    })

print(f"Found {len(log_self_enc)} self-encryptions in log")

# Group by character
from collections import Counter
char_counts = Counter(se['char'] for se in log_self_enc)
pb_char_counts = Counter(se['pb_char'] for se in log_self_enc)

print(f"\nSelf-encryption by plaintext char:")
for char, count in char_counts.most_common(10):
    print(f"  {char}: {count}")

print(f"\nSelf-encryption by post-plugboard char (core fixed point):")
for char, count in pb_char_counts.most_common(10):
    print(f"  {char}: {count}")

# Show some examples
print(f"\nFirst 5 examples:")
for se in log_self_enc[:5]:
    print(f"  Day {se['day']}, order={se['order']}, setting={se['setting']}, pos={se['pos']}: {se['char']}→{se['char']} (pb→{se['pb_char']})")
