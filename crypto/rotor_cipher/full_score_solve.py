#!/usr/bin/env python3
"""
Full scoring solver - uses ALL log data for verification.
Scores on sample + all log data to avoid false positives.
"""

import random
import time
import re
from multiprocessing import Pool, cpu_count
from itertools import combinations

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

SELF_ENC_POS = [3, 19, 27]
SELF_ENC_INPUTS = [idx('Q'), idx('B'), idx('E')]

def parse_log():
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()
    days = []
    current_day = None
    for line in lines:
        line = line.strip()
        day_match = re.match(r"(\d+): rotor: \[(.+?)\], plugboard: \[(.+?)\] setting: \[(.+?)\]", line)
        if day_match:
            if current_day is not None:
                days.append(current_day)
            rotor_str = day_match.group(2)
            rotor_order = [s.strip().strip("'") for s in rotor_str.split(',')]
            pb_str = day_match.group(3)
            pb_pairs = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            pb = list(range(N))
            for a, b in pb_pairs:
                pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
            set_str = day_match.group(4)
            settings = [idx(s.strip().strip("'")) for s in set_str.split(',')]
            current_day = {'order': rotor_order, 'pb': pb, 'settings': settings, 'messages': []}
            continue
        msg_match = re.match(r"(\d+): msg: ([A-Z]+) ct: ([A-Z]+)", line)
        if msg_match and current_day is not None:
            pt = [idx(c) for c in msg_match.group(2)]
            ct = [idx(c) for c in msg_match.group(3)]
            current_day['messages'].append((pt, ct))
    if current_day is not None:
        days.append(current_day)
    return days

all_days = parse_log()
print(f"Loaded {len(all_days)} days, {sum(len(d['messages']) for d in all_days)} messages")

def inverse(p):
    inv = [0] * N
    for i, v in enumerate(p): inv[v] = i
    return inv

def rotor_at_pos(base, pos, x):
    return (base[(x + pos) % N] - pos) % N

def rotor_inv_at_pos(inv, pos, x):
    return (inv[(x + pos) % N] - pos) % N

def get_positions(notches, starts, length):
    positions = []
    pos = list(starts)
    x_notch, y_notch = notches
    for _ in range(length):
        was1 = (pos[0] == x_notch)
        pos[0] = (pos[0] + 1) % N
        if was1:
            was2 = (pos[1] == y_notch)
            pos[1] = (pos[1] + 1) % N
            if was2:
                pos[2] = (pos[2] + 1) % N
        positions.append(tuple(pos))
    return positions

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    matches = 0
    for i, (p1, p2, p3) in enumerate(positions):
        c = sample_pb[idx(sample_pt[i])]
        c = rotor_at_pos(RX, p1, c)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, p3, c)
        c = rotor_inv_at_pos(ry_inv, p2, c)
        c = rotor_inv_at_pos(rx_inv, p1, c)
        c = sample_pb[c]
        if c == idx(sample_ct[i]):
            matches += 1
    return matches

def full_log_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch):
    """Score against ALL log data."""
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    rotors = {'X': (RX, rx_inv), 'Y': (RY, ry_inv), 'Z': (RZ, rz_inv)}
    notches = {'X': x_notch, 'Y': y_notch, 'Z': z_notch}
    
    total = 0
    matches = 0
    
    for day in all_days:
        order = day['order']
        pb = day['pb']
        settings = day['settings']
        
        R1, R1_inv = rotors[order[0]]
        R2, R2_inv = rotors[order[1]]
        R3, R3_inv = rotors[order[2]]
        n1 = notches[order[0]]
        n2 = notches[order[1]]
        
        for pt, ct in day['messages']:
            positions = get_positions([n1, n2], settings, len(pt))
            for char_idx in range(len(pt)):
                p1, p2, p3 = positions[char_idx]
                c = pb[pt[char_idx]]
                c = rotor_at_pos(R1, p1, c)
                c = rotor_at_pos(R2, p2, c)
                c = rotor_at_pos(R3, p3, c)
                c = Ref[c]
                c = rotor_inv_at_pos(R3_inv, p3, c)
                c = rotor_inv_at_pos(R2_inv, p2, c)
                c = rotor_inv_at_pos(R1_inv, p1, c)
                c = pb[c]
                
                total += 1
                if c == ct[char_idx]:
                    matches += 1
    
    return matches, total

def check_self_enc(RX, RY, RZ, positions, f1, f2):
    for i, pos_idx in enumerate(SELF_ENC_POS):
        p1, p2, p3 = positions[pos_idx]
        L = SELF_ENC_INPUTS[i]
        c = rotor_at_pos(RX, p1, L)
        c = rotor_at_pos(RY, p2, c)
        c = rotor_at_pos(RZ, p3, c)
        if c != f1 and c != f2:
            return False
    return True

def build_reflector(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(12):
        a, b = others[2*i], others[2*i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_ref(ref, f1, f2):
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

def combined_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch, positions, f1, f2):
    """Combined score: sample + log percentage."""
    if not check_self_enc(RX, RY, RZ, positions, f1, f2):
        return -1, 0
    
    sample = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
    log_matches, log_total = full_log_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch)
    log_pct = 100 * log_matches / log_total if log_total > 0 else 0
    
    # Combine: prioritize log percentage, but sample matters too
    return sample + log_pct, log_pct

def worker(args):
    f1, f2, x_notch, y_notch, z_notch, seed = args
    random.seed(seed)
    
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    
    best_combined = 0
    best_log_pct = 0
    best_config = None
    
    for _ in range(10):
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        
        if not check_self_enc(RX, RY, RZ, positions, f1, f2):
            continue
        
        Ref = build_reflector(f1, f2)
        combined, log_pct = combined_score(RX, RY, RZ, Ref, x_notch, y_notch, z_notch, positions, f1, f2)
        
        no_improve = 0
        while no_improve < 200:
            choice = random.random()
            
            if choice < 0.25:
                new_RX = mutate_perm(RX)
                new_combined, new_log = combined_score(new_RX, RY, RZ, Ref, x_notch, y_notch, z_notch, positions, f1, f2)
                if new_combined >= 0 and new_combined >= combined:
                    RX = new_RX
                    no_improve = 0 if new_combined > combined else no_improve + 1
                    combined, log_pct = new_combined, new_log
                else:
                    no_improve += 1
            elif choice < 0.5:
                new_RY = mutate_perm(RY)
                new_combined, new_log = combined_score(RX, new_RY, RZ, Ref, x_notch, y_notch, z_notch, positions, f1, f2)
                if new_combined >= 0 and new_combined >= combined:
                    RY = new_RY
                    no_improve = 0 if new_combined > combined else no_improve + 1
                    combined, log_pct = new_combined, new_log
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_combined, new_log = combined_score(RX, RY, new_RZ, Ref, x_notch, y_notch, z_notch, positions, f1, f2)
                if new_combined >= 0 and new_combined >= combined:
                    RZ = new_RZ
                    no_improve = 0 if new_combined > combined else no_improve + 1
                    combined, log_pct = new_combined, new_log
                else:
                    no_improve += 1
            else:
                new_Ref = mutate_ref(Ref, f1, f2)
                new_combined, new_log = combined_score(RX, RY, RZ, new_Ref, x_notch, y_notch, z_notch, positions, f1, f2)
                if new_combined >= combined:
                    Ref = new_Ref
                    no_improve = 0 if new_combined > combined else no_improve + 1
                    combined, log_pct = new_combined, new_log
                else:
                    no_improve += 1
        
        if combined > best_combined:
            best_combined = combined
            best_log_pct = log_pct
            sample = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
            best_config = (sample, log_pct, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, z_notch, f1, f2)
    
    return best_config

def main():
    print("=== Full Score Solver ===\n", flush=True)
    
    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)
    
    start = time.time()
    best_sample = 0
    best_log_pct = 0
    best_result = None
    
    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)
    
    for fp_idx, (f1, f2) in enumerate(fixed_pairs[:30]):
        if time.time() - start > 300:
            break
        
        # Sample some notch combinations
        notch_combos = [(x, y, z) for x in range(N) for y in range(N) for z in range(N)]
        random.shuffle(notch_combos)
        notch_combos = notch_combos[:100]  # Sample 100 combinations
        
        tasks = [(f1, f2, xn, yn, zn, int(time.time()*1000000)+xn*676+yn*26+zn) 
                 for xn, yn, zn in notch_combos]
        
        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)
        
        for result in results:
            if result:
                sample, log_pct, RX, RY, RZ, Ref, x_n, y_n, z_n, _, _ = result
                if log_pct > best_log_pct or (log_pct == best_log_pct and sample > best_sample):
                    best_sample = sample
                    best_log_pct = log_pct
                    best_result = result
                    print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)},{chr_idx(z_n)}): "
                          f"sample={sample}/35, log={log_pct:.1f}%", flush=True)
        
        print(f"Fixed pair {fp_idx+1}/30: best_sample={best_sample}/35, best_log={best_log_pct:.1f}% ({time.time()-start:.1f}s)", flush=True)
    
    print(f"\n=== Final ({time.time()-start:.1f}s) ===")
    if best_result:
        sample, log_pct, RX, RY, RZ, Ref, x_n, y_n, z_n, f1, f2 = best_result
        print(f"Best: sample={sample}/35, log={log_pct:.1f}%")
        
        if sample >= 30 and log_pct >= 90:
            rx_str = ''.join(chr_idx(r) for r in RX)
            ry_str = ''.join(chr_idx(r) for r in RY)
            rz_str = ''.join(chr_idx(r) for r in RZ)
            pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                           for i in range(N) if i < Ref[i]])
            ref_str = '_'.join(''.join(p) for p in pairs)
            print(f"\nPotential solution:")
            print(f"RX: {rx_str}")
            print(f"RY: {ry_str}")
            print(f"RZ: {rz_str}")
            print(f"Ref: {pairs}")
            print(f"Flag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")

if __name__ == "__main__":
    main()
