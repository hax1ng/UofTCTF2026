#!/usr/bin/env python3
"""
Targeted solver exploiting Z position equality constraint.

Key insight: When all 3 self-encryption positions have the same Z position,
and 2 of 3 must hit the same fixed point (by pigeonhole), the corresponding
b values (RY outputs) must be IDENTICAL.
"""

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
sample_settings = [idx('O'), idx('J'), idx('B')]  # 14, 9, 1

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

def log_score_sample(RX, RY, RZ, Ref, x_notch, y_notch, rotor_order, days_to_check=None):
    """Score against log data."""
    if days_to_check is None:
        days_to_check = range(len(all_days))
    
    rx_inv, ry_inv, rz_inv = inverse(RX), inverse(RY), inverse(RZ)
    rotors = {'X': (RX, rx_inv), 'Y': (RY, ry_inv), 'Z': (RZ, rz_inv)}
    notches = {'X': x_notch, 'Y': y_notch, 'Z': 0}  # Z notch doesn't matter for 6 chars
    
    total = 0
    matches = 0
    
    for day_idx in days_to_check:
        day = all_days[day_idx]
        order = day['order']
        pb = day['pb']
        settings = day['settings']
        
        # Map order to rotors
        R1, R1_inv = rotors[order[0]]
        R2, R2_inv = rotors[order[1]]
        R3, R3_inv = rotors[order[2]]
        n1 = notches[order[0]]
        n2 = notches[order[1]]
        
        # Sample some messages
        for msg_idx in range(min(10, len(day['messages']))):
            pt, ct = day['messages'][msg_idx]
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

def get_rotor_output(RX, RY, RZ, positions, pos_idx, letter):
    p1, p2, p3 = positions[pos_idx]
    c = letter
    c = rotor_at_pos(RX, p1, c)
    c = rotor_at_pos(RY, p2, c)
    c = rotor_at_pos(RZ, p3, c)
    return c

def check_self_enc(RX, RY, RZ, positions, f1, f2):
    for i, pos_idx in enumerate(SELF_ENC_POS):
        out = get_rotor_output(RX, RY, RZ, positions, pos_idx, SELF_ENC_INPUTS[i])
        if out != f1 and out != f2:
            return False
    return True

def build_reflector_2fixed(f1, f2, seed=None):
    others = [i for i in range(N) if i != f1 and i != f2]
    if seed is not None:
        random.seed(seed)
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

def mutate_ref_2fixed(ref, f1, f2):
    pairs = [(i, ref[i]) for i in range(N) if i < ref[i]]
    if len(pairs) < 2:
        return ref
    new = ref[:]
    (a, b), (c, d) = random.sample(pairs, 2)
    new[a], new[c] = c, a
    new[b], new[d] = d, b
    return new

def derive_from_equality(positions, f1, f2, eq_case):
    """
    Given equality case, derive constraints.
    Returns list of (b_value, z_position, fixed_point) constraints.
    """
    se_positions = [positions[p] for p in SELF_ENC_POS]
    x_pos = [p[0] for p in se_positions]
    y_pos = [p[1] for p in se_positions]
    z_pos = [p[2] for p in se_positions]
    
    i, j = eq_case
    k = 3 - i - j
    
    # If z_pos[i] == z_pos[j], then b[i] must equal b[j] for RZ to map both to f1
    if z_pos[i] == z_pos[j]:
        # b[i] = b[j] constraint
        return True, {'b_equal': (i, j), 'z_same': True}
    else:
        # Different Z positions, can have different b values
        return True, {'b_equal': None, 'z_same': False}

def worker(args):
    f1, f2, x_notch, y_notch, seed = args
    random.seed(seed)
    
    positions = get_positions([x_notch, y_notch], sample_settings, 35)
    
    best_score = 0
    best_log_pct = 0
    best_config = None
    
    # Try each equality case
    for eq_case in [(0, 1), (0, 2), (1, 2)]:
        valid, info = derive_from_equality(positions, f1, f2, eq_case)
        
        for _ in range(20):  # Multiple random starts
            RX = list(range(N))
            RY = list(range(N))
            RZ = list(range(N))
            random.shuffle(RX)
            random.shuffle(RY)
            random.shuffle(RZ)
            
            if not check_self_enc(RX, RY, RZ, positions, f1, f2):
                continue
            
            Ref = build_reflector_2fixed(f1, f2)
            score = sample_score(RX, RY, RZ, Ref, x_notch, y_notch)
            
            # Hill climbing
            no_improve = 0
            while no_improve < 300:
                choice = random.random()
                
                if choice < 0.3:
                    new_RX = mutate_perm(RX)
                    if check_self_enc(new_RX, RY, RZ, positions, f1, f2):
                        new_score = sample_score(new_RX, RY, RZ, Ref, x_notch, y_notch)
                        if new_score >= score:
                            RX = new_RX
                            no_improve = 0 if new_score > score else no_improve + 1
                            score = new_score
                        else:
                            no_improve += 1
                    else:
                        no_improve += 1
                elif choice < 0.5:
                    new_RY = mutate_perm(RY)
                    if check_self_enc(RX, new_RY, RZ, positions, f1, f2):
                        new_score = sample_score(RX, new_RY, RZ, Ref, x_notch, y_notch)
                        if new_score >= score:
                            RY = new_RY
                            no_improve = 0 if new_score > score else no_improve + 1
                            score = new_score
                        else:
                            no_improve += 1
                    else:
                        no_improve += 1
                elif choice < 0.7:
                    new_RZ = mutate_perm(RZ)
                    if check_self_enc(RX, RY, new_RZ, positions, f1, f2):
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
            
            if score >= 28:  # Promising, check log
                log_matches, log_total = log_score_sample(RX, RY, RZ, Ref, x_notch, y_notch, 
                                                          ['X', 'Y', 'Z'], [3])  # Day 3 uses XYZ
                log_pct = 100 * log_matches / log_total if log_total > 0 else 0
                
                if score > best_score or (score == best_score and log_pct > best_log_pct):
                    best_score = score
                    best_log_pct = log_pct
                    best_config = (score, log_pct, RX[:], RY[:], RZ[:], Ref[:], x_notch, y_notch, f1, f2)
    
    return best_config

def main():
    print("=== Targeted Solver with Log Verification ===\n", flush=True)
    
    ncpu = max(1, cpu_count() - 1)
    print(f"Using {ncpu} workers\n", flush=True)
    
    start = time.time()
    best_sample = 0
    best_log_pct = 0
    best_result = None
    
    fixed_pairs = list(combinations(range(N), 2))
    random.shuffle(fixed_pairs)
    
    for fp_idx, (f1, f2) in enumerate(fixed_pairs[:50]):  # Limit to 50 pairs for speed
        if time.time() - start > 300:
            break
        
        tasks = [(f1, f2, xn, yn, int(time.time()*1000000)+xn*26+yn) 
                 for xn in range(N) for yn in range(N)]
        
        with Pool(ncpu) as pool:
            results = pool.map(worker, tasks)
        
        for result in results:
            if result:
                score, log_pct, RX, RY, RZ, Ref, x_n, y_n, _, _ = result
                if score > best_sample or (score == best_sample and log_pct > best_log_pct):
                    best_sample = score
                    best_log_pct = log_pct
                    best_result = result
                    print(f"fixed=({chr_idx(f1)},{chr_idx(f2)}) notch=({chr_idx(x_n)},{chr_idx(y_n)}): "
                          f"sample={score}/35, log={log_pct:.1f}%", flush=True)
        
        print(f"Fixed pair {fp_idx+1}/50: best={best_sample}/35, log={best_log_pct:.1f}% ({time.time()-start:.1f}s)", flush=True)
    
    print(f"\n=== Final ({time.time()-start:.1f}s) ===")
    if best_result:
        score, log_pct, RX, RY, RZ, Ref, x_n, y_n, f1, f2 = best_result
        print(f"Best: sample={score}/35, log={log_pct:.1f}%")
        
        if score >= 33 and log_pct >= 90:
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
