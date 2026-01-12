#!/usr/bin/env python3
"""Test the 31/35 solution against all log data."""

import re

N = 26
def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

def parse_log():
    days = []
    with open('rotor_cipher.log', 'r') as f:
        lines = f.readlines()

    day_pattern = r"(\d+): rotor: \['([A-Z])', '([A-Z])', '([A-Z])'\], plugboard: \[(.*?)\] setting: \['([A-Z])', '([A-Z])', '([A-Z])'\]"

    current_day = None
    for line in lines:
        line = line.strip()
        match = re.match(day_pattern, line)
        if match:
            if current_day:
                days.append(current_day)
            day_idx = int(match.group(1))
            rotor_order = [match.group(2), match.group(3), match.group(4)]
            pb_str = match.group(5)
            settings = [match.group(6), match.group(7), match.group(8)]
            pb_pairs = []
            pair_matches = re.findall(r"\('([A-Z])', '([A-Z])'\)", pb_str)
            for a, b in pair_matches:
                pb_pairs.append((a, b))
            current_day = {
                'day': day_idx,
                'rotor_order': rotor_order,
                'plugboard': pb_pairs,
                'settings': settings,
                'messages': []
            }
        else:
            msg_match = re.match(r"\d+: msg: ([A-Z]+) ct: ([A-Z]+)", line)
            if msg_match and current_day:
                current_day['messages'].append((msg_match.group(1), msg_match.group(2)))

    if current_day:
        days.append(current_day)
    return days

log_days = parse_log()
print(f"Loaded {len(log_days)} days")
total_msgs = sum(len(d['messages']) for d in log_days)
print(f"Total messages: {total_msgs}")

sample_pt = "THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG"
sample_ct = "ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ"
sample_pb_pairs = [('B','P'), ('C','D'), ('F','W'), ('N','X'), ('S','V'), ('U','Y')]

def create_plugboard(pairs):
    pb = list(range(N))
    for a, b in pairs:
        pb[idx(a)], pb[idx(b)] = idx(b), idx(a)
    return pb

sample_pb = create_plugboard(sample_pb_pairs)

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
    for _ in range(length):
        was1 = (pos[0] == notches[0])
        pos[0] = (pos[0] + 1) % N
        if was1:
            was2 = (pos[1] == notches[1])
            pos[1] = (pos[1] + 1) % N
            if was2:
                pos[2] = (pos[2] + 1) % N
        positions.append(tuple(pos))
    return positions

# Best 31/35 solution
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

x_notch = idx('F')
y_notch = idx('N')
z_notch = idx('C')

rx_inv = inverse(RX)
ry_inv = inverse(RY)
rz_inv = inverse(RZ)

rotor_map = {'X': (RX, rx_inv), 'Y': (RY, ry_inv), 'Z': (RZ, rz_inv)}
notch_map = {'X': x_notch, 'Y': y_notch, 'Z': z_notch}

def encrypt_char_with_order(c, rotors, rotor_invs, positions, ref, pb):
    p1, p2, p3 = positions
    r1, r2, r3 = rotors
    ri1, ri2, ri3 = rotor_invs
    c = pb[c]
    c = rotor_at_pos(r1, p1, c)
    c = rotor_at_pos(r2, p2, c)
    c = rotor_at_pos(r3, p3, c)
    c = ref[c]
    c = rotor_inv_at_pos(ri3, p3, c)
    c = rotor_inv_at_pos(ri2, p2, c)
    c = rotor_inv_at_pos(ri1, p1, c)
    c = pb[c]
    return c

# Test sample
positions = get_positions([x_notch, y_notch], [idx('O'), idx('J'), idx('B')], 35)
sample_matches = 0
for i, pos in enumerate(positions):
    c = encrypt_char_with_order(idx(sample_pt[i]),
                               [RX, RY, RZ], [rx_inv, ry_inv, rz_inv],
                               pos, Ref, sample_pb)
    if c == idx(sample_ct[i]):
        sample_matches += 1
print(f"Sample score: {sample_matches}/35")

# Test each log day
log_total = 0
for day in log_days:
    order = day['rotor_order']
    r1, ri1 = rotor_map[order[0]]
    r2, ri2 = rotor_map[order[1]]
    r3, ri3 = rotor_map[order[2]]
    notches = [notch_map[order[0]], notch_map[order[1]]]
    settings = [idx(s) for s in day['settings']]
    pb = create_plugboard(day['plugboard'])

    day_matches = 0
    day_total = 0
    for pt, ct in day['messages']:
        positions = get_positions(notches, settings, 6)
        for i, pos in enumerate(positions):
            c = encrypt_char_with_order(idx(pt[i]),
                                       [r1, r2, r3], [ri1, ri2, ri3],
                                       pos, Ref, pb)
            if c == idx(ct[i]):
                day_matches += 1
            day_total += 1

    log_total += day_matches
    if day['day'] < 3:  # Show first few days
        print(f"Day {day['day']}: {day_matches}/{day_total} ({100*day_matches/day_total:.1f}%)")

print(f"\nLog total: {log_total}/{total_msgs * 6} ({100*log_total/(total_msgs*6):.1f}%)")
max_total = 35 + total_msgs * 6
print(f"Combined: {sample_matches + log_total}/{max_total}")
