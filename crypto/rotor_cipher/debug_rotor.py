#!/usr/bin/env python3
"""Debug rotor permutation."""

import numpy as np
import string

N = 26
ALPHA = string.ascii_uppercase

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# My implementation
def rotor_forward_perm(rotor_base, pos):
    """Returns array where result[input] = output"""
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

# Original implementation
def original_curr_perm_matrix(rotor_perm_str, pos):
    rotor_perm = [idx(c) for c in rotor_perm_str]
    rotor_perm_matrix = np.eye(N, dtype=int)[rotor_perm]
    idx_arr = (np.arange(N, dtype=int) + pos) % N
    return rotor_perm_matrix[np.ix_(idx_arr, idx_arr)].T

RY_str = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
RY = [idx(c) for c in RY_str]

print("Rotor string:", RY_str)
print("As indices:", RY[:10], "...")

# Test at pos=0
pos = 0
my_perm = rotor_forward_perm(RY, pos)
perm_matrix = original_curr_perm_matrix(RY_str, pos)

print(f"\nAt pos={pos}:")
print("My permutation array (perm[input]=output):")
print([f"{chr_idx(i)}->{chr_idx(my_perm[i])}" for i in range(5)])

print("\nMatrix test:")
for inp in range(5):
    vec = np.zeros(N, dtype=int)
    vec[inp] = 1
    out_vec = perm_matrix @ vec
    out = np.argmax(out_vec)
    print(f"  {chr_idx(inp)} -> {chr_idx(out)}")

# Check inverse too
print("\nMatrix inverse test:")
perm_matrix_inv = np.linalg.inv(perm_matrix).astype(int)
for inp in range(5):
    vec = np.zeros(N, dtype=int)
    vec[inp] = 1
    out_vec = perm_matrix_inv @ vec
    out = np.argmax(out_vec)
    print(f"  {chr_idx(inp)} -> {chr_idx(out)}")

# My inverse
my_inv = [0]*N
for i, p in enumerate(my_perm):
    my_inv[p] = i
print("\nMy inverse (inv[output]=input):")
print([f"{chr_idx(i)}->{chr_idx(my_inv[i])}" for i in range(5)])
