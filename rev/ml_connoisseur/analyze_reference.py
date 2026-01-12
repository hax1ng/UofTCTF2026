#!/usr/bin/env python3
"""
Analyze the reference features and templates to find patterns.
"""

import torch
import numpy as np
from PIL import Image

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Get reference features
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)
print(f"Reference shape: {reference.shape}")
print(f"Reference range: [{reference.min():.4f}, {reference.max():.4f}]")
print(f"Reference mean: {reference.mean():.4f}")
print(f"Reference std: {reference.std():.4f}")

# Get parameters
perm1 = weights['G0gosqu1d.goGosqUId']  # [3, 65536]
perm2 = weights['G0gosqu1d.GOg0SQUid']  # [3, 65536]
mean = weights['G0gosqu1d.g0G0sQU1d']   # [3]
std = weights['G0gosqu1d.gog0sqU1d']    # [3]

print(f"\nPermutation 1 shape: {perm1.shape}")
print(f"Permutation 2 shape: {perm2.shape}")
print(f"Mean: {mean}")
print(f"Std: {std}")

# Get convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]
print(f"\nNumber of conv kernels: {len(kernels)}")

# Get 32 target digits
target_keys = sorted([k for k in weights.keys() if 'GOgOSqu1d' in k and k.count('.') == 2],
                    key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
digits = [int(weights[k].item()) for k in target_keys if weights[k].numel() == 1]
print(f"\n32 target digits: {digits}")

# Get templates
large_buffers = [(k, weights[k]) for k in weights.keys() if weights[k].numel() == 23592960]
print(f"\nLarge template buffer found: {len(large_buffers)}")
for k, v in large_buffers:
    templates = v.view(120, 3, 256, 256)
    print(f"  {k}: {v.shape} -> reshaped to {templates.shape}")

    # Analyze first few templates
    print("\n  Template statistics:")
    for i in range(5):
        t = templates[i]
        print(f"    Template {i}: range=[{t.min():.4f}, {t.max():.4f}], mean={t.mean():.4f}")

    # Save first template as image to visualize
    for i in range(3):
        t = templates[i]
        t_norm = (t - t.min()) / (t.max() - t.min())
        img_np = (t_norm.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
        Image.fromarray(img_np).save(f'template_{i}.png')
        print(f"\n  Saved template_{i}.png")

# Check what the XOR of all digits gives
xor_result = 0
for d in digits:
    xor_result ^= d
print(f"\nXOR of all digits: {xor_result}")

# Check if digits spell anything when treated as characters
# Maybe base-N encoding?
print(f"\nDigits as decimal string: {''.join(map(str, digits))}")

# Maybe they're pairs of digits that form ASCII?
pairs = []
for i in range(0, len(digits)-1, 2):
    val = digits[i] * 10 + digits[i+1]
    pairs.append(val)
print(f"Pairs as decimal: {pairs}")
try:
    ascii_from_pairs = ''.join(chr(v) for v in pairs if 32 <= v < 127)
    print(f"Pairs as ASCII (printable): {ascii_from_pairs}")
except:
    pass

# Maybe they're indices into some alphabet?
alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
try:
    indexed = ''.join(alphabet[d] for d in digits)
    print(f"Digits as alphabet index: {indexed}")
except:
    pass

# Inverse convolution to get pre-conv features
print("\n=== Inverse Convolution Analysis ===")
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
det = torch.linalg.det(forward_matrix)
print(f"Forward matrix determinant: {det:.6f}")

inverse_matrix = torch.linalg.inv(forward_matrix)
ref_flat = reference.view(192, 1024)
inverted = inverse_matrix @ ref_flat
inverted = inverted.view(1, 192, 32, 32)
print(f"Inverted features range: [{inverted.min():.4f}, {inverted.max():.4f}]")

# Reshape to [1, 3, 65536]
inv_flat = inverted.view(1, 3, 65536)
print(f"Inverted flat shape: {inv_flat.shape}")
print(f"Inverted flat range per channel:")
for c in range(3):
    print(f"  Channel {c}: [{inv_flat[0, c].min():.4f}, {inv_flat[0, c].max():.4f}]")

# Apply inverse permutation
result = torch.zeros_like(inv_flat)
for c in range(3):
    result[0, c].scatter_(0, perm1[c].long(), inv_flat[0, c])

result_img = result.view(1, 3, 256, 256)
print(f"\nAfter inverse permutation shape: {result_img.shape}")

# Denormalize
solution = result_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)
print(f"Solution range: [{solution.min():.4f}, {solution.max():.4f}]")

# How much is out of [0, 1]?
below_zero = (solution < 0).sum().item()
above_one = (solution > 1).sum().item()
total_pixels = solution.numel()
print(f"Pixels < 0: {below_zero} ({100*below_zero/total_pixels:.2f}%)")
print(f"Pixels > 1: {above_one} ({100*above_one/total_pixels:.2f}%)")

# Save clamped solution
solution_clamped = solution.clamp(0, 1)
img_np = (solution_clamped.squeeze(0).permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_np).save('computed_solution.png')
print("\nSaved computed_solution.png")

# Save unclamped solution (for visualization)
sol_viz = (solution - solution.min()) / (solution.max() - solution.min())
img_np = (sol_viz.squeeze(0).permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_np).save('computed_solution_viz.png')
print("Saved computed_solution_viz.png (normalized for visualization)")

# Check if solution looks like one of the templates
print("\n=== Comparing solution to templates ===")
for k, v in large_buffers:
    templates = v.view(120, 3, 256, 256)
    for i in range(120):
        t = templates[i:i+1]
        mse = ((solution - t) ** 2).mean().item()
        if mse < 0.1:
            print(f"Template {i} MSE with solution: {mse:.6f} <- CLOSE!")
