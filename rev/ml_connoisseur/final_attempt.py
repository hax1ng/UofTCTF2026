#!/usr/bin/env python3
"""
Final systematic attempt to find the solution image.
"""

import torch
import numpy as np
from PIL import Image
import subprocess

weights = torch.load('weights.pt', map_location='cpu')

# Get reference
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

# Get all convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k].squeeze() for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

# Get permutations
perm1 = weights['G0gosqu1d.goGosqUId']
perm2 = weights['G0gosqu1d.GOg0SQUid']

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']

print("=" * 60)
print("Final Systematic Inversion")
print("=" * 60)

# Compute inverse of convolution product
forward = torch.eye(192)
for k in kernels:
    forward = k.float() @ forward

inv_forward = torch.linalg.inv(forward)

# Apply inverse convolution to reference
ref_spatial = reference.view(192, 1024)
inverted = inv_forward @ ref_spatial  # [192, 1024]

def test_image(path):
    try:
        result = subprocess.run(
            ['python3', 'chal.py', path],
            capture_output=True,
            text=True,
            timeout=120
        )
        return result.stdout.strip().split('\n')[-1]
    except Exception as e:
        return f"ERROR: {e}"

def save_and_test(tensor, name, apply_perm=None):
    """Save tensor as image and optionally apply permutation."""
    t = tensor.clone()

    if apply_perm is not None:
        t_flat = t.view(3, 65536)
        t_unperm = torch.gather(t_flat, 1, apply_perm.long())
        t = t_unperm.view(3, 256, 256)

    # Denormalize
    t = t * std.view(3, 1, 1) + mean.view(3, 1, 1)
    t = t.clamp(0, 1)

    img = (t.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img).save(name)

    result = test_image(name)
    print(f"  {name}: {result}")
    return result == "you got it!"

# Method 1: Direct reshape [192, 1024] -> [3, 256, 256]
print("\nMethod 1: Direct reshape after inverse conv")
inverted_img = inverted.view(3, 256, 256)
if save_and_test(inverted_img, 'final_direct.png'):
    print("*** SOLUTION FOUND! ***")

# Method 2: With permutation
print("\nMethod 2: With permutation perm1")
if save_and_test(inverted_img, 'final_perm1.png', perm1):
    print("*** SOLUTION FOUND! ***")

print("\nMethod 3: With permutation perm2")
if save_and_test(inverted_img, 'final_perm2.png', perm2):
    print("*** SOLUTION FOUND! ***")

# Method 4: Different reshape [64, 3, 32, 32] -> [3, 256, 256]
print("\nMethod 4: Patch-based reshape")
inv_patches = inverted.view(64, 3, 32, 32)
inv_patches = inv_patches.view(8, 8, 3, 32, 32)
inv_patches = inv_patches.permute(2, 0, 3, 1, 4).contiguous().view(3, 256, 256)
if save_and_test(inv_patches, 'final_patches.png'):
    print("*** SOLUTION FOUND! ***")

# Method 5: Reverse order of reshape
print("\nMethod 5: Alternative patch arrangement")
inv_patches2 = inverted.view(3, 64, 32, 32)
inv_patches2 = inv_patches2.view(3, 8, 8, 32, 32)
inv_patches2 = inv_patches2.permute(0, 1, 3, 2, 4).contiguous().view(3, 256, 256)
if save_and_test(inv_patches2, 'final_patches2.png'):
    print("*** SOLUTION FOUND! ***")

# Method 6: Try without inverse conv (maybe it's just permutation)
print("\nMethod 6: Reference direct (no conv inverse)")
ref_img = reference.view(3, 256, 256)
if save_and_test(ref_img, 'final_ref_direct.png'):
    print("*** SOLUTION FOUND! ***")

if save_and_test(ref_img, 'final_ref_perm1.png', perm1):
    print("*** SOLUTION FOUND! ***")

if save_and_test(ref_img, 'final_ref_perm2.png', perm2):
    print("*** SOLUTION FOUND! ***")

# Method 7: Create inverse permutation manually
print("\nMethod 7: Create and apply inverse permutation")
inv_perm1 = torch.zeros_like(perm1)
for c in range(3):
    for i in range(65536):
        inv_perm1[c, perm1[c, i]] = i

ref_img = reference.view(3, 256, 256)
if save_and_test(ref_img, 'final_inv_perm1.png', inv_perm1):
    print("*** SOLUTION FOUND! ***")

inv_perm2 = torch.zeros_like(perm2)
for c in range(3):
    for i in range(65536):
        inv_perm2[c, perm2[c, i]] = i

if save_and_test(ref_img, 'final_inv_perm2.png', inv_perm2):
    print("*** SOLUTION FOUND! ***")

print("\n" + "=" * 60)
print("Testing complete")
print("=" * 60)
