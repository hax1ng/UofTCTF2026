#!/usr/bin/env python3
"""Verify my rotor_forward_perm matches the original numpy implementation."""

import numpy as np
import string

N = 26
ALPHA = string.ascii_uppercase

def idx(c): return ord(c) - ord('A')
def chr_idx(i): return chr(ord('A') + i)

# My implementation
def rotor_forward_perm(rotor_base, pos):
    return [(rotor_base[(x + pos) % N] - pos) % N for x in range(N)]

# Original implementation (from rotor_cipher.py)
def original_curr_perm(rotor_perm_str, pos):
    rotor_perm = [idx(c) for c in rotor_perm_str]
    rotor_perm_matrix = np.eye(N, dtype=int)[rotor_perm]
    idx_arr = (np.arange(N, dtype=int) + pos) % N
    perm_matrix = rotor_perm_matrix[np.ix_(idx_arr, idx_arr)].T
    # Convert matrix to permutation array
    result = [np.argmax(perm_matrix[:, i]) for i in range(N)]
    return result

# Test with placeholder RY
RY_str = "AJDKSIRUXBLHWTMCQGZNPYFVOE"
RY = [idx(c) for c in RY_str]

print("Testing rotor permutation implementations...")
for pos in range(N):
    my_result = rotor_forward_perm(RY, pos)
    orig_result = original_curr_perm(RY_str, pos)
    
    if my_result != orig_result:
        print(f"MISMATCH at pos {pos}!")
        print(f"  My:   {my_result}")
        print(f"  Orig: {orig_result}")
        break
else:
    print("All positions match!")

# Let's verify the actual transformation
print("\nVerifying transformation meaning...")
print("My formula: R(p)[x] = (R[(x + p) % N] - p) % N")
print("This means: input x goes to output (R[(x + p) % N] - p) % N")

# Test: for x=0, pos=0, where does input 0 go?
x = 0
pos = 0
my_output = rotor_forward_perm(RY, pos)[x]
print(f"\nTest: x={x}, pos={pos}")
print(f"  RY[0] = {RY[0]} = {chr_idx(RY[0])}")
print(f"  My output: {my_output} = {chr_idx(my_output)}")

# Using matrix
orig_perm = original_curr_perm(RY_str, pos)
print(f"  Orig output: {orig_perm[x]} = {chr_idx(orig_perm[x])}")

# Check: is my permutation array perm[i] = output for input i?
# Or is it perm[output] = input?
print("\nMatrix interpretation:")
rotor_perm = [idx(c) for c in RY_str]
rotor_perm_matrix = np.eye(N, dtype=int)[rotor_perm]
idx_arr = (np.arange(N, dtype=int) + pos) % N
perm_matrix = rotor_perm_matrix[np.ix_(idx_arr, idx_arr)].T
print(f"perm_matrix shape: {perm_matrix.shape}")

# In the encryption: vec = perm_matrix @ vec
# This means new_vec[i] = sum(perm_matrix[i,j] * old_vec[j])
# Since vec is one-hot, if input is at position j, output is at argmax(perm_matrix[:,j])

# Let's trace through
input_vec = np.zeros(N, dtype=int)
input_vec[0] = 1  # Input is 'A' (index 0)
output_vec = perm_matrix @ input_vec
output_pos = np.argmax(output_vec)
print(f"Input A (0), output {chr_idx(output_pos)} ({output_pos})")

# Compare with my array
print(f"My perm[0] = {my_result[0]} = {chr_idx(my_result[0])}")
