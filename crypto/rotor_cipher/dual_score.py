#!/usr/bin/env python3
"""
Use both sample and log data for scoring.
"""

import random
import time
import re
from collections import defaultdict
from multiprocessing import Pool, cpu_count

N = 26
Z_NOTCH = 2

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

def create_pb(pairs):
    pb = list(range(N))
    for a, b in pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

sample_pb = create_pb(sample_pb_pairs)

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

def encrypt_char(c, RX, RY, RZ, Ref, x_pos, y_pos, z_pos, pb, order):
    c = pb[c]
    
    rx_inv = inverse(RX)
    ry_inv = inverse(RY)
    rz_inv = inverse(RZ)
    
    if order == ('X', 'Y', 'Z'):
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
    elif order == ('X', 'Z', 'Y'):
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
    elif order == ('Y', 'X', 'Z'):
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
    elif order == ('Y', 'Z', 'X'):
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RZ, z_pos, c)
        c = rotor_at_pos(RX, x_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
    elif order == ('Z', 'X', 'Y'):
        c = rotor_at_pos(RZ, z_pos, c)
        c = rotor_at_pos(RX, x_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
    elif order == ('Z', 'Y', 'X'):
        c = rotor_at_pos(RZ, z_pos, c)
        c = rotor_at_pos(RY, y_pos, c)
        c = rotor_at_pos(RX, x_pos, c)
        c = Ref[c]
        c = rotor_inv_at_pos(rx_inv, x_pos, c)
        c = rotor_inv_at_pos(ry_inv, y_pos, c)
        c = rotor_inv_at_pos(rz_inv, z_pos, c)
    
    return pb[c]

def sample_score(RX, RY, RZ, Ref, x_notch, y_notch):
    x_start, y_start, z_start = idx('O'), idx('J'), idx('B')
    positions = get_positions(x_notch, y_notch, x_start, y_start, z_start, 35)
    matches = 0
    for i, (x_pos, y_pos, z_pos) in enumerate(positions):
        result = encrypt_char(idx(sample_pt[i]), RX, RY, RZ, Ref, x_pos, y_pos, z_pos, sample_pb, ('X', 'Y', 'Z'))
        if result == idx(sample_ct[i]):
            matches += 1
    return matches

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
                    'rotor_order': tuple([match.group(2), match.group(3), match.group(4)]),
                    'plugboard': list(re.findall(r"\('([A-Z])', '([A-Z])'\)", match.group(5))),
                    'setting': [idx(match.group(6)), idx(match.group(7)), idx(match.group(8))],
                    'messages': []
                }
                days.append(current_day)
        elif current_day and 'msg:' in line:
            match = re.match(r"\s*\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if match: current_day['messages'].append((match.group(1), match.group(2)))
    return days

LOG_DATA = parse_log()

def log_score(RX, RY, RZ, Ref, x_notch, y_notch):
    total = 0
    for day in LOG_DATA[:5]:  # Use first 5 days for speed
        order = day['rotor_order']
        pb = create_pb(day['plugboard'])
        setting = day['setting']
        
        # Determine starting positions based on order
        if order[0] == 'X':
            r0_start = setting[0]
        elif order[0] == 'Y':
            r0_start = setting[1]
        else:
            r0_start = setting[2]
        
        for msg, ct in day['messages'][:20]:  # 20 messages per day
            for pos_in_msg, (m_char, c_char) in enumerate(zip(msg, ct)):
                # Get positions
                if order[0] == 'X':
                    positions = get_positions(x_notch, y_notch, setting[0], setting[1], setting[2], pos_in_msg + 1)
                elif order[0] == 'Y':
                    positions = get_positions(y_notch, Z_NOTCH, setting[1], setting[2], setting[0], pos_in_msg + 1)
                else:  # Z first
                    positions = get_positions(Z_NOTCH, x_notch, setting[2], setting[0], setting[1], pos_in_msg + 1)
                
                x_pos, y_pos, z_pos = positions[-1]
                result = encrypt_char(idx(m_char), RX, RY, RZ, Ref, x_pos, y_pos, z_pos, pb, order)
                if result == idx(c_char):
                    total += 1
    return total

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

def combined_score(RX, RY, RZ, Ref, x_notch, y_notch):
    s_score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
    # Weight sample heavily since it's the final target
    return s_score * 20  # Just use sample score for now

def worker(args):
    seed, max_time = args
    random.seed(seed)
    
    best_score = 0
    best_sample = 0
    best_config = None
    start = time.time()
    
    while time.time() - start < max_time:
        f1, f2 = sorted(random.sample(range(N), 2))
        RX = list(range(N))
        RY = list(range(N))
        RZ = list(range(N))
        random.shuffle(RX)
        random.shuffle(RY)
        random.shuffle(RZ)
        x_notch = random.randint(0, N-1)
        y_notch = random.randint(0, N-1)
        Ref = random_reflector_2fixed(f1, f2)
        
        score = combined_score(RX, RY, RZ, Ref, x_notch, y_notch)
        s_score = score // 20
        
        no_improve = 0
        while no_improve < 8000:
            choice = random.random()
            
            if choice < 0.35:
                new_RX = mutate_perm(RX)
                new_score = combined_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RX = new_RX
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                    s_score = score // 20
                else:
                    no_improve += 1
            elif choice < 0.55:
                new_RY = mutate_perm(RY)
                new_score = combined_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RY = new_RY
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                    s_score = score // 20
                else:
                    no_improve += 1
            elif choice < 0.75:
                new_RZ = mutate_perm(RZ)
                new_score = combined_score(RX, RY, new_RZ, Ref, x_notch, y_notch)
                if new_score >= score:
                    RZ = new_RZ
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                    s_score = score // 20
                else:
                    no_improve += 1
            elif choice < 0.90:
                new_Ref = mutate_ref_2fixed(Ref, f1, f2)
                new_score = combined_score(RX, RY, RZ, new_Ref, x_notch, y_notch)
                if new_score >= score:
                    Ref = new_Ref
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                    s_score = score // 20
                else:
                    no_improve += 1
            else:
                new_xn = random.randint(0, N-1)
                new_yn = random.randint(0, N-1)
                new_score = combined_score(RX, RY, RZ, Ref, new_xn, new_yn)
                if new_score >= score:
                    x_notch, y_notch = new_xn, new_yn
                    no_improve = 0 if new_score > score else no_improve + 1
                    score = new_score
                    s_score = score // 20
                else:
                    no_improve += 1
            
            if s_score == 35:
                return (35, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
        
        if s_score > best_sample:
            best_sample = s_score
            best_config = (s_score, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
    
    return best_config

def main():
    print("=== Dual Score Search ===", flush=True)
    
    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers", flush=True)
    
    start = time.time()
    best_overall = 0
    best_result = None
    
    batch = 0
    while time.time() - start < 600:
        tasks = [(int(time.time() * 1000000) + i + batch * 10000, 60) for i in range(ncpu)]
        
        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)
        
        for result in results:
            if result and result[0] > best_overall:
                best_overall = result[0]
                best_result = result
                score, RX, RY, RZ, Ref, x_n, y_n, f1, f2 = result
                print(f"Batch {batch}: New best {score}/35 at X@{chr_idx(x_n)}, Y@{chr_idx(y_n)}, fixed=({chr_idx(f1)},{chr_idx(f2)})", flush=True)
                
                if score == 35:
                    rx_str = ''.join(chr_idx(r) for r in RX)
                    ry_str = ''.join(chr_idx(r) for r in RY)
                    rz_str = ''.join(chr_idx(r) for r in RZ)
                    pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                                   for i in range(N) if i < Ref[i]])
                    ref_str = '_'.join(''.join(p) for p in pairs)
                    print(f"\nRX: {rx_str}")
                    print(f"RY: {ry_str}")
                    print(f"RZ: {rz_str}")
                    print(f"Ref: {pairs}")
                    print(f"\nFlag: uoftctf{{{rx_str}_{ry_str}_{rz_str}_{ref_str}}}")
                    return
        
        batch += 1
        if batch % 5 == 0:
            print(f"Batch {batch}: best so far {best_overall}/35 ({time.time()-start:.1f}s)", flush=True)
    
    print(f"\n=== Final: {best_overall}/35 ({time.time()-start:.1f}s) ===", flush=True)
    if best_result:
        score, RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_result
        rx_str = ''.join(chr_idx(r) for r in RX)
        ry_str = ''.join(chr_idx(r) for r in RY)
        rz_str = ''.join(chr_idx(r) for r in RZ)
        print(f"RX: {rx_str}")
        print(f"RY: {ry_str}")
        print(f"RZ: {rz_str}")
        pairs = sorted([(chr_idx(min(i, Ref[i])), chr_idx(max(i, Ref[i])))
                       for i in range(N) if i < Ref[i]])
        print(f"Ref: {pairs}")

if __name__ == "__main__":
    main()
