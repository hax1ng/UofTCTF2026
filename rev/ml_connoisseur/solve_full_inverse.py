#!/usr/bin/env python3
"""
Full inversion attempt using all convolution kernels and permutations.
"""

import torch
import numpy as np
from PIL import Image

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Get reference
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

# Get permutations
perm1 = weights['G0gosqu1d.goGosqUId']  # [3, 65536]
perm2 = weights['G0gosqu1d.GOg0SQUid']  # [3, 65536]

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']

# Get templates
templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)

# Get target digits
target_digits = weights['G0gosqu1d.G0gOSQU1d']

print("=" * 60)
print("Full Inversion Attempt")
print("=" * 60)

# Get ALL 32 convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)

conv_matrices = []
for key in conv_keys:
    kernel = weights[key]
    if kernel.shape == torch.Size([192, 192, 1, 1]):
        conv_matrices.append(kernel.squeeze())  # [192, 192]

print(f"Loaded {len(conv_matrices)} convolution matrices")

# The VM applies these convolutions in sequence (or some combination)
# Let's try different interpretations:

print("\n" + "=" * 60)
print("Strategy 1: Product of all convolutions")
print("=" * 60)

# Compute product: M = M_31 @ M_30 @ ... @ M_0
combined = torch.eye(192, dtype=torch.float32)
for m in conv_matrices:
    combined = combined @ m.float()

print(f"Combined matrix rank: {torch.linalg.matrix_rank(combined.float())}")

# Invert
try:
    combined_inv = torch.linalg.inv(combined.float())
    print("Matrix is invertible")

    # Apply to reference
    ref_spatial = reference.view(192, 1024)  # [192, 32*32]
    inverted = combined_inv @ ref_spatial  # [192, 1024]

    # Reshape to image-like [3, 256, 256]
    # 192 * 1024 = 196,608 = 3 * 65536 = 3 * 256 * 256
    inverted_flat = inverted.flatten()  # [196608]
    inverted_img = inverted_flat.view(3, 256, 256)

    # Apply inverse permutation using perm1
    result = torch.zeros_like(inverted_img.view(3, 65536))
    for c in range(3):
        # perm1[c] tells us where each input position goes in output
        # To invert: result[i] = inverted_img[perm1[c, i]]
        for i in range(65536):
            src_idx = perm1[c, i].item()
            if 0 <= src_idx < 65536:
                result[c, i] = inverted_img.view(3, 65536)[c, src_idx]

    result_img = result.view(3, 256, 256)
    result_unnorm = result_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_clamped = result_unnorm.clamp(0, 1)

    img_array = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save('solution_full_inv_perm1.png')
    print("Saved: solution_full_inv_perm1.png")

    # Try with perm2
    result2 = torch.zeros_like(inverted_img.view(3, 65536))
    for c in range(3):
        for i in range(65536):
            src_idx = perm2[c, i].item()
            if 0 <= src_idx < 65536:
                result2[c, i] = inverted_img.view(3, 65536)[c, src_idx]

    result2_img = result2.view(3, 256, 256)
    result2_unnorm = result2_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result2_clamped = result2_unnorm.clamp(0, 1)

    img_array = (result2_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save('solution_full_inv_perm2.png')
    print("Saved: solution_full_inv_perm2.png")

except Exception as e:
    print(f"Error: {e}")

print("\n" + "=" * 60)
print("Strategy 2: Sum of convolutions")
print("=" * 60)

# Maybe convolutions are added, not multiplied
combined_sum = torch.zeros(192, 192, dtype=torch.float32)
for m in conv_matrices:
    combined_sum += m.float()

print(f"Sum matrix rank: {torch.linalg.matrix_rank(combined_sum)}")

try:
    sum_inv = torch.linalg.inv(combined_sum)
    print("Sum matrix is invertible")

    ref_spatial = reference.view(192, 1024)
    inverted = sum_inv @ ref_spatial

    inverted_flat = inverted.flatten()
    inverted_img = inverted_flat.view(3, 256, 256)

    # Direct (no permutation)
    result_unnorm = inverted_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_clamped = result_unnorm.clamp(0, 1)

    img_array = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save('solution_sum_inv.png')
    print("Saved: solution_sum_inv.png")
except Exception as e:
    print(f"Error: {e}")

print("\n" + "=" * 60)
print("Strategy 3: Average of convolutions")
print("=" * 60)

combined_avg = combined_sum / len(conv_matrices)
try:
    avg_inv = torch.linalg.inv(combined_avg)
    print("Avg matrix is invertible")

    ref_spatial = reference.view(192, 1024)
    inverted = avg_inv @ ref_spatial

    inverted_flat = inverted.flatten()
    inverted_img = inverted_flat.view(3, 256, 256)

    result_unnorm = inverted_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_clamped = result_unnorm.clamp(0, 1)

    img_array = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save('solution_avg_inv.png')
    print("Saved: solution_avg_inv.png")
except Exception as e:
    print(f"Error: {e}")

print("\n" + "=" * 60)
print("Strategy 4: Templates weighted by target digits")
print("=" * 60)

# Maybe the solution is a specific weighted combination of templates
# based on target digits

# Each template is [3, 256, 256]
# We have 32 target digits (indices 0-9)
# But we have 120 templates

# Try: for each of 32 positions, use template[digit] weighted
result = torch.zeros(3, 256, 256)
for i, d in enumerate(target_digits):
    idx = int(d.item())
    if idx < 120:
        # Weight by position or just add
        result += templates[idx]

result = result / len(target_digits)
result_unnorm = result * std.view(3, 1, 1) + mean.view(3, 1, 1)
result_clamped = result_unnorm.clamp(0, 1)

img_array = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_array).save('solution_weighted_templates.png')
print("Saved: solution_weighted_templates.png")

print("\n" + "=" * 60)
print("Strategy 5: Template at index sum(digits)")
print("=" * 60)

# Maybe there's a specific template that's the answer
total = sum(int(d.item()) for d in target_digits)
print(f"Sum of digits: {total}")

if total < 120:
    t = templates[total]
    t_unnorm = t * std.view(3, 1, 1) + mean.view(3, 1, 1)
    t_clamped = t_unnorm.clamp(0, 1)

    img_array = (t_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save(f'solution_template_{total}.png')
    print(f"Saved: solution_template_{total}.png")

print("\n" + "=" * 60)
print("Strategy 6: Direct reference reshape without inversion")
print("=" * 60)

# Maybe the reference IS the answer, just reshaped
# The channels might be split differently

# Try [64, 3, 32, 32] = 196608 - treating as 64 RGB patches
ref_patches = reference.view(64, 3, 32, 32)
print(f"As patches: {ref_patches.shape}")

# Rearrange into [3, 8, 8, 32, 32] = [3, 256, 256]
# 8x8 grid of 32x32 patches
ref_grid = ref_patches.view(8, 8, 3, 32, 32).permute(2, 0, 3, 1, 4).contiguous()
ref_grid = ref_grid.view(3, 256, 256)

ref_grid_unnorm = ref_grid * std.view(3, 1, 1) + mean.view(3, 1, 1)
ref_grid_clamped = ref_grid_unnorm.clamp(0, 1)

img_array = (ref_grid_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_array).save('solution_ref_patches.png')
print("Saved: solution_ref_patches.png")

print("\n" + "=" * 60)
print("Strategy 7: Analyze reference structure")
print("=" * 60)

# Look at the structure of the reference more carefully
ref_flat = reference.view(3, 65536)
print(f"Reference per-channel stats:")
for c in range(3):
    ch = ref_flat[c]
    print(f"  Channel {c}: mean={ch.mean():.4f}, std={ch.std():.4f}, min={ch.min():.4f}, max={ch.max():.4f}")

# Check if channels are correlated
from scipy.stats import pearsonr
import warnings
warnings.filterwarnings('ignore')

r01, _ = pearsonr(ref_flat[0].numpy(), ref_flat[1].numpy())
r02, _ = pearsonr(ref_flat[0].numpy(), ref_flat[2].numpy())
r12, _ = pearsonr(ref_flat[1].numpy(), ref_flat[2].numpy())
print(f"Channel correlations: 0-1: {r01:.4f}, 0-2: {r02:.4f}, 1-2: {r12:.4f}")

# Check if reference equals any permuted version of templates
print("\n" + "=" * 60)
print("Strategy 8: Check if reference matches permuted template")
print("=" * 60)

for i in range(min(20, 120)):
    t = templates[i].view(3, 65536)
    # Apply perm2 to template (forward direction)
    t_permuted = torch.gather(t, 1, perm2.long())
    # Reshape and check similarity to reference channels
    mse = ((t_permuted.view(1, 3, 256, 256) - ref_flat.view(1, 3, 256, 256)) ** 2).mean()
    if mse < 1.0:
        print(f"Template {i} after perm2: MSE = {mse:.6f}")

print("\n" + "=" * 60)
print("Generated images ready for testing")
print("=" * 60)
print("Test with: python3 chal.py <image>.png")
