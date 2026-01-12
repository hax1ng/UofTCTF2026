#!/usr/bin/env python3
"""Focused solver using self-encryption + log verification."""

import random
import time
import re
from itertools import combinations
from multiprocessing import Pool, cpu_count

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb = list(range(N))
for a, b in [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]:
    sample_pb[idx(a)], sample_pb[idx(b)] = idx(b), idx(a)
sample_settings = [idx('O'), idx('J'), idx('B')]

SELF_ENC = [(3, idx('Q')), (19, idx('B')), (27, idx('E'))]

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
            day_num = int(day_match.group(1))
            rotor_str = day_match.group(2)
            rotor_order = [s.strip().strip("'") for s in rotor_str.split(',')]
            pb_str = day_match.group(3)
            pb_pairs = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            pb = list(range(N))
            for a, b in pb_pairs:
                pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
            set_str = day_match.group(4)
            settings = [idx(s.strip().strip("'")) for s in set_str.split(',')]
            current_day = {'day': day_num, 'order': rotor_order, 'pb': pb, 'settings': settings, 'messages': []}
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
day3 = all_days[3]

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

def get_rotor_output(RX, RY, RZ, x_notch, y_notch, pos_idx, letter):
    positions = get_positions([x_notch, y_notch], sample_settings, pos_idx + 1)
    p1, p2, p3 = positions[pos_idx]
    c = letter
    c = rotor_at_pos(RX, p1, c)
    c = rotor_at_pos(RY, p2, c)
    c = rotor_at_pos(RZ, p3, c)
    return c

def check_self_enc(RX, RY, RZ, x_notch, y_notch, f1, f2):
    for pos_idx, letter in SELF_ENC:
        out = get_rotor_output(RX, RY, RZ, x_notch, y_notch, pos_idx, letter)
        if out != f1 and out != f2:
            return False
    return True

def random_reflector_2fixed(f1, f2):
    others = [i for i in range(N) if i != f1 and i != f2]
    random.shuffle(others)
    ref = list(range(N))
    for i in range(0, 24, 2):
        a, b = others[i], others[i+1]
        ref[a], ref[b] = b, a
    return ref

def mutate_perm(p):
    new = p[:]
    i, j = random.sample(range(N), 2)
    new[i], new[j] = new[j], new[i]
    return new

def mutate_ref_2fixed(ref, f1, f2):
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

def worker(args):
    f1, f2, x_notch, y_notch, seed = args
    random.seed(seed)
    
    best_score = 0
    best_config = None
    
    for _ in range(30):
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        
        if not check_self_enc(RX, RY, RZ, x_notch, y_notch, f1, f2):
            continue
            
        Ref = random_reflector_2fixed(f1, f2)
        score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
        
        no_improve = 0
        while no_improve < 500:
            choice = random.random()
            
            if choice < 0.35:
                new_RX = mutate_perm(RX)
                if check_self_enc(new_RX, RY, RZ, x_notch, y_notch, f1, f2):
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
                if check_self_enc(RX, new_RY, RZ, x_notch, y_notch, f1, f2):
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
                if check_self_enc(RX, RY, new_RZ, x_notch, y_notch, f1, f2):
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
        
        if score > best_score:
            best_score = score
            best_config = (score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
    
    return best_config

def main():
    print("=== Focused Solver ===", flush=True)
    
    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)
    
    start = time.time()
    best_sample = 0
    best_result = None
    
    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)
    
    for fp_idx, (f1, f2) in enumerate(fixed_pairs):
        if time.time() - start > 600:
            break
        
        tasks = [(f1, f2, xn, yn, int(time.time()*1000000)+xn*26+yn) 
                 for xn in range(N) for yn in range(N)]
        
        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)
        
        for result in results:
            if result and result[0] > best_sample:
                best_sample = result[0]
                best_result = result
                x_n, y_n = result[5], result[6]
                print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)}): sample={result[0]}/35", flush=True)
        
        print(f"Fixed pair {fp_idx+1}/325: best={best_sample}/35 ({time.time()-start:.1f}s)", flush=True)
    
    print(f"\n=== Final ({time.time()-start:.1f}s) ===")
    if best_result:
        print(f"Best sample: {best_result[0]}/35")

if __name__ == "__main__":
    main()
