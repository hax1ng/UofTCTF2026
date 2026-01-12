#!/usr/bin/env python3
"""
Trace the model's forward pass to understand the transformation.
"""

import torch
import torch.nn.functional as F
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')

# Get reference as [1, 192, 32, 32]
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

# Get permutation
perm1 = weights['G0gosqu1d.goGosqUId']
perm2 = weights['G0gosqu1d.GOg0SQUid']

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']

# Get convolution kernels (32 of them, [192, 192, 1, 1])
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

print("=" * 60)
print("Understanding the forward transformation")
print("=" * 60)

print(f"\nReference shape: {reference.shape}")
print(f"Reference range: [{reference.min():.4f}, {reference.max():.4f}]")

print(f"\nPermutation shapes: perm1={perm1.shape}, perm2={perm2.shape}")
print(f"Mean: {mean}")
print(f"Std: {std}")

print(f"\nNumber of conv kernels: {len(kernels)}")
if kernels:
    print(f"Kernel shape: {kernels[0].shape}")

# Check if perm1 and perm2 are inverses
print("\n--- Checking if permutations are inverses ---")
for c in range(3):
    # If perm2 = inverse of perm1, then perm1[perm2[i]] = i
    test = torch.zeros(65536)
    for i in range(65536):
        test[int(perm1[c, int(perm2[c, i])])] = 1
    if test.sum() == 65536:
        print(f"  Channel {c}: perm1[perm2[x]] gives all unique values")

# Let me understand the data flow:
# 1. Input image [1, 3, 256, 256]
# 2. Normalize: (x - mean) / std
# 3. Apply permutation (gather with perm1 or perm2)
# 4. Reshape to [1, 192, 32, 32]
# 5. Apply 32 1x1 convolutions
# 6. Compare to reference

# To invert:
# 1. Apply inverse convolutions to reference -> [1, 192, 32, 32]
# 2. Reshape to [1, 3, 256, 256] (how?)
# 3. Apply inverse permutation (scatter with perm)
# 4. Denormalize: x * std + mean

# The issue is the reshape from [1, 192, 32, 32] to [1, 3, 256, 256]
# 192 * 32 * 32 = 196608 = 3 * 256 * 256 = 196608 ✓

# But how is the reshape done? Let's check the gather pattern...
print("\n--- Analyzing gather/permutation pattern ---")

# The gather applies the permutation to flattened channels
# For an input [1, 3, H, W], after normalizing:
# x_flat = x.view(1, 3, H*W)
# x_perm = gather(x_flat, dim=2, index=perm)
# Then reshape to [1, 192, 32, 32]

# Let me check if reference directly encodes an image via linear transform
print("\n--- Computing inverse convolution product ---")
forward = torch.eye(192)
for k in kernels:
    forward = k.squeeze().float() @ forward

print(f"Forward matrix determinant: {torch.linalg.det(forward):.6f}")
inv_forward = torch.linalg.inv(forward)

# Apply inverse to reference
ref_spatial = reference.view(192, 1024)  # [192, 32*32]
inverted = inv_forward @ ref_spatial  # [192, 1024]

print(f"Inverted shape: {inverted.shape}")
print(f"Inverted range: [{inverted.min():.4f}, {inverted.max():.4f}]")

# The inverted data should be the permuted, normalized image in [192, 32, 32] = [3*64, 32, 32]
# Let's try different interpretations

# Interpretation 1: [192, 1024] = [3, 64*1024] = [3, 65536] = [3, 256*256]
print("\n--- Interpretation 1: Direct channel mapping ---")
inv_img1 = inverted.view(3, 65536)  # If first 64 go to R, next 64 to G, next 64 to B
print(f"inv_img1 shape: {inv_img1.shape}")

# Apply inverse permutation (scatter)
result1 = torch.zeros_like(inv_img1)
for c in range(3):
    # scatter: result[perm[i]] = source[i] for all i
    result1[c].scatter_(0, perm1[c].long(), inv_img1[c])

result1_img = result1.view(3, 256, 256)
# Denormalize
result1_img = result1_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
print(f"Result1 range: [{result1_img.min():.4f}, {result1_img.max():.4f}]")

# Save
result1_clamped = result1_img.clamp(0, 1)
img1 = (result1_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img1).save('trace_interp1.png')

# Interpretation 2: [192, 1024] = [64, 3, 1024] interleaved
print("\n--- Interpretation 2: Interleaved patches ---")
inv_img2 = inverted.view(64, 3, 1024)
# Each of the 64 groups is a 3x32x32 patch = [3, 1024] arranged somehow
# Rearrange to 8x8 grid
inv_img2 = inv_img2.view(8, 8, 3, 32, 32)
inv_img2 = inv_img2.permute(2, 0, 3, 1, 4).contiguous().view(3, 256, 256)

# Apply inverse permutation
result2 = torch.zeros(3, 65536)
for c in range(3):
    result2[c].scatter_(0, perm1[c].long(), inv_img2.view(3, 65536)[c])
result2_img = result2.view(3, 256, 256)
result2_img = result2_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
print(f"Result2 range: [{result2_img.min():.4f}, {result2_img.max():.4f}]")

result2_clamped = result2_img.clamp(0, 1)
img2 = (result2_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img2).save('trace_interp2.png')

# Interpretation 3: Use perm2 instead of perm1
print("\n--- Interpretation 3: Using perm2 ---")
result3 = torch.zeros_like(inv_img1)
for c in range(3):
    result3[c].scatter_(0, perm2[c].long(), inv_img1[c])

result3_img = result3.view(3, 256, 256)
result3_img = result3_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
print(f"Result3 range: [{result3_img.min():.4f}, {result3_img.max():.4f}]")

result3_clamped = result3_img.clamp(0, 1)
img3 = (result3_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img3).save('trace_interp3.png')

# Interpretation 4: No permutation applied, just reshape and denorm
print("\n--- Interpretation 4: No permutation ---")
result4_img = inverted.view(3, 256, 256)
result4_img = result4_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
print(f"Result4 range: [{result4_img.min():.4f}, {result4_img.max():.4f}]")

result4_clamped = result4_img.clamp(0, 1)
img4 = (result4_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img4).save('trace_interp4.png')

# Interpretation 5: Try gather instead of scatter
print("\n--- Interpretation 5: Gather instead of scatter ---")
result5 = torch.gather(inv_img1, 1, perm1.long())
result5_img = result5.view(3, 256, 256)
result5_img = result5_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
print(f"Result5 range: [{result5_img.min():.4f}, {result5_img.max():.4f}]")

result5_clamped = result5_img.clamp(0, 1)
img5 = (result5_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img5).save('trace_interp5.png')

# Interpretation 6: Try gather with perm2
print("\n--- Interpretation 6: Gather with perm2 ---")
result6 = torch.gather(inv_img1, 1, perm2.long())
result6_img = result6.view(3, 256, 256)
result6_img = result6_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
print(f"Result6 range: [{result6_img.min():.4f}, {result6_img.max():.4f}]")

result6_clamped = result6_img.clamp(0, 1)
img6 = (result6_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img6).save('trace_interp6.png')

print("\n" + "=" * 60)
print("Saved trace_interp1.png through trace_interp6.png")
print("=" * 60)
