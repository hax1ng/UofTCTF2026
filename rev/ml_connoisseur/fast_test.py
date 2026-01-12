#!/usr/bin/env python3
"""
Fast test without running the slow model - analyze patterns in the weights.
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')

# Get all relevant tensors
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

perm1 = weights['G0gosqu1d.goGosqUId']  # [3, 65536]
perm2 = weights['G0gosqu1d.GOg0SQUid']  # [3, 65536]
mean = weights['G0gosqu1d.g0G0sQU1d']   # [3]
std = weights['G0gosqu1d.gog0sqU1d']    # [3]

templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)

# 32 target digits
digits = weights['G0gosqu1d.G0gOSQU1d'].tolist()
print(f"32 target digits: {digits}")

# Get conv kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys]

# Compute the forward convolution matrix
print("\n=== Analyzing convolution chain ===")
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
print(f"Forward matrix det: {torch.linalg.det(forward_matrix):.6f}")

# Compute inverse
inverse_matrix = torch.linalg.inv(forward_matrix)

# Apply inverse to reference to get pre-conv features
ref_flat = reference.view(192, 1024)
pre_conv = inverse_matrix @ ref_flat
pre_conv = pre_conv.view(1, 192, 32, 32)
print(f"Pre-conv features range: [{pre_conv.min():.4f}, {pre_conv.max():.4f}]")

# Reshape to [1, 3, 65536] and apply inverse permutation
pre_conv_flat = pre_conv.view(1, 3, 65536)
solution_perm = torch.zeros_like(pre_conv_flat)
for c in range(3):
    solution_perm[0, c].scatter_(0, perm1[c].long(), pre_conv_flat[0, c])

# Reshape to image
solution_img = solution_perm.view(1, 3, 256, 256)

# Denormalize
solution = solution_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)
print(f"Solution range: [{solution.min():.4f}, {solution.max():.4f}]")

# Check how many pixels are out of bounds
total = solution.numel()
below = (solution < 0).sum().item()
above = (solution > 1).sum().item()
print(f"Pixels out of [0,1]: {below + above} ({100*(below+above)/total:.2f}%)")

# Now check if the templates could help
print("\n=== Analyzing templates ===")
print(f"Templates shape: {templates.shape}")
print(f"Templates range: [{templates.min():.4f}, {templates.max():.4f}]")

# Check if each template, when passed through the forward path, produces any pattern
print("\nNormalizing and permuting templates...")
normalized_templates = (templates - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
print(f"Normalized templates range: [{normalized_templates.min():.4f}, {normalized_templates.max():.4f}]")

# Apply permutation to templates (just the first one to see)
t0 = normalized_templates[0:1]  # [1, 3, 256, 256]
t0_flat = t0.view(1, 3, 65536)
t0_perm = torch.zeros_like(t0_flat)
for c in range(3):
    t0_perm[0, c] = torch.gather(t0_flat[0, c], 0, perm1[c].long())
t0_perm = t0_perm.view(1, 192, 32, 32)
print(f"Template 0 after perm: range [{t0_perm.min():.4f}, {t0_perm.max():.4f}]")

# Apply conv
t0_conv = (forward_matrix @ t0_perm.view(192, 1024)).view(1, 192, 32, 32)
print(f"Template 0 after conv: range [{t0_conv.min():.4f}, {t0_conv.max():.4f}]")

# Compare to reference
mse = ((t0_conv - reference) ** 2).mean().item()
print(f"Template 0 MSE with reference: {mse:.6f}")

# Try all templates quickly (just linear part, no relu)
print("\n=== Testing all templates (linear forward) ===")
best_mse = float('inf')
best_idx = -1

for i in range(120):
    t = normalized_templates[i:i+1]
    t_flat = t.view(1, 3, 65536)
    t_perm = torch.zeros_like(t_flat)
    for c in range(3):
        t_perm[0, c] = torch.gather(t_flat[0, c], 0, perm1[c].long())
    t_perm = t_perm.view(1, 192, 32, 32)
    t_conv = (forward_matrix @ t_perm.view(192, 1024)).view(1, 192, 32, 32)
    mse = ((t_conv - reference) ** 2).mean().item()

    if mse < best_mse:
        best_mse = mse
        best_idx = i
        if mse < 1.0:
            print(f"Template {i}: MSE={mse:.6f}")

print(f"\nBest template: {best_idx} with MSE={best_mse:.6f}")

# What if we combine templates using the target digits?
print("\n=== Testing template combinations using digits ===")

# Digits might be indices into templates (modulo 10 for digit classification)
# Or they might indicate how to combine templates

# Try: for each digit d at position i, use template (i*10 + d)?
# Or: digits are weights/coefficients

# First, check if digit patterns match template indices
digit_set = set(digits)
print(f"Unique digits: {sorted(digit_set)}")

# Check if each position's digit indicates which template to use at that spatial position
# 32 positions, 32 digits, could correspond to 32 patches?

# The reference is [192, 32, 32] = [192 channels, 32x32 spatial]
# 32 digits for 32 "blocks"?

# Let's look at the structure: 32 conv kernels, 32 digits, 32 blocks in VM
print("\n=== Pattern Analysis ===")

# The VM has 32 iterations of: chunk, process, concat, swap
# Each uses 1 convolution kernel
# Each digit might indicate something about that block

# Try combining templates based on digit values
# Each template is 3x256x256 = 196608 values
# Solution needs 196608 values

# What if we pick template[digits[i]] for the i-th patch?
# 32 digits * ? patches/digit

# Actually, let's check: 196608 / 32 = 6144 values per "block"
# 6144 / 3 = 2048 values per channel per block
# 2048 = 32 * 64, so each block is 64 values from each of 32 positions per channel

# Hmm, this is getting complex. Let me try a simpler combination.

# Combine: sum(template[d] for d in digits)
combined = templates[digits[0]]
for d in digits[1:]:
    combined = combined + templates[d]
combined = combined / 32  # Average

# Normalize and forward
combined_norm = (combined.unsqueeze(0) - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
combined_flat = combined_norm.view(1, 3, 65536)
combined_perm = torch.zeros_like(combined_flat)
for c in range(3):
    combined_perm[0, c] = torch.gather(combined_flat[0, c], 0, perm1[c].long())
combined_perm = combined_perm.view(1, 192, 32, 32)
combined_conv = (forward_matrix @ combined_perm.view(192, 1024)).view(1, 192, 32, 32)
mse = ((combined_conv - reference) ** 2).mean().item()
print(f"Sum of digit-indexed templates: MSE={mse:.6f}")

# Try weighted combination based on digit values
weighted = torch.zeros_like(templates[0])
for i, d in enumerate(digits):
    weighted = weighted + d * templates[i % 120]
# Normalize
weighted_norm = (weighted.unsqueeze(0) - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
weighted_flat = weighted_norm.view(1, 3, 65536)
weighted_perm = torch.zeros_like(weighted_flat)
for c in range(3):
    weighted_perm[0, c] = torch.gather(weighted_flat[0, c], 0, perm1[c].long())
weighted_perm = weighted_perm.view(1, 192, 32, 32)
weighted_conv = (forward_matrix @ weighted_perm.view(192, 1024)).view(1, 192, 32, 32)
mse = ((weighted_conv - reference) ** 2).mean().item()
print(f"Digit-weighted templates: MSE={mse:.6f}")

# One more thing - maybe the inverse solution is actually correct but needs adjustment?
# Let's save it and test with the actual model later
print("\n=== Saving computed solution ===")
solution_clamped = solution.clamp(0, 1)
img_np = (solution_clamped.squeeze(0).permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_np).save('computed_solution_v2.png')
print("Saved computed_solution_v2.png")

# Also save unclamped but quantized
solution_q = ((solution * 255).round() / 255).clamp(0, 1)
img_np = (solution_q.squeeze(0).permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_np).save('computed_solution_quantized.png')
print("Saved computed_solution_quantized.png")
