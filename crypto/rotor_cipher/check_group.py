#!/usr/bin/env python3
"""Check the failing group in detail."""

import string
import re
from collections import defaultdict

ALPHA = string.ascii_uppercase
N = 26

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def compute_inverse(perm):
    inv = [0] * N
    for i, p in enumerate(perm): inv[p] = i
    return inv

def compose(p1, p2):
    return [p1[p2[i]] for i in range(N)]

def parse_log(filename):
    with open(filename, 'r') as f:
        content = f.read()
    sample_pt = re.search(r'Sample Plaintext: ([A-Z]+)', content).group(1)
    sample_ct = re.search(r'Sample Ciphertext: ([A-Z]+)', content).group(1)
    days = []
    current_day = None
    for line in content.split('\n'):
        line = line.strip()
        if not line: continue
        if line[0].isdigit() and 'rotor:' in line:
            match = re.match(r"(\d+): rotor: \['([XYZ])', '([XYZ])', '([XYZ])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]", line)
            if match:
                current_day = {
                    'day': int(match.group(1)),
                    'rotor_order': [match.group(2), match.group(3), match.group(4)],
                    'plugboard': list(re.findall(r"\('([A-Z])', '([A-Z])'\)", match.group(5))),
                    'setting': [match.group(6), match.group(7), match.group(8)],
                    'messages': []
                }
                days.append(current_day)
        elif current_day and 'msg:' in line:
            match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match: current_day['messages'].append((match.group(1), match.group(2)))
    return sample_pt, sample_ct, days

def main():
    sample_pt, sample_ct, days = parse_log('rotor_cipher.log')
    
    print("Looking for day with order ZXY and setting that gives R1 positions Y,Z,A,B,C,D")
    print("Need setting[0] = X (23) since positions = (23+1+i) % 26 = 24,25,0,1,2,3 = Y,Z,A,B,C,D")
    
    for day in days:
        order = tuple(day['rotor_order'])
        setting = day['setting']
        if order == ('Z', 'X', 'Y') and idx(setting[0]) == 23:  # X
            print(f"\nFound Day {day['day']}:")
            print(f"  Order: {order}")
            print(f"  Setting: {setting}")
            print(f"  R2={setting[1]} ({idx(setting[1])}), R3={setting[2]} ({idx(setting[2])})")
            print(f"  Plugboard: {day['plugboard']}")
            
            # Check if R2=R, R3=T
            if setting[1] == 'R' and setting[2] == 'T':
                print("  ** This matches the failing group! **")
                print(f"\n  First 5 messages:")
                for i, (msg, ct) in enumerate(day['messages'][:5]):
                    print(f"    {msg} -> {ct}")
                
                # Build partial permutation for each position
                pb = list(range(N))
                for a, b in day['plugboard']:
                    pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
                
                by_pos = defaultdict(dict)
                for msg, ct in day['messages']:
                    for pos in range(len(msg)):
                        r1_pos = (23 + 1 + pos) % N  # Y,Z,A,B,C,D
                        pt_inner = pb[idx(msg[pos])]
                        ct_inner = pb[idx(ct[pos])]
                        
                        if pt_inner in by_pos[r1_pos] and by_pos[r1_pos][pt_inner] != ct_inner:
                            print(f"  CONFLICT at R1={chr_idx(r1_pos)}: {chr_idx(pt_inner)}->{chr_idx(by_pos[r1_pos][pt_inner])} vs {chr_idx(ct_inner)}")
                        by_pos[r1_pos][pt_inner] = ct_inner
                
                print(f"\n  Data points per position:")
                for r1_pos in [24, 25, 0, 1, 2, 3]:  # Y,Z,A,B,C,D
                    print(f"    R1={chr_idx(r1_pos)}: {len(by_pos[r1_pos])} mappings")

if __name__ == "__main__":
    main()
