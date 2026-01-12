#!/usr/bin/env python3
"""
Attempt to invert the feature extraction to find the input image.
Key insight: input [3, 256, 256] and output [192, 32, 32] have same element count (196,608)
"""

import torch
import numpy as np
from PIL import Image
import os

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

print("=" * 60)
print("Analyzing feature extraction inversion")
print("=" * 60)

# Get key tensors
ref_bufs = []
for name in ['G0gosqu1d.GOg0SQu1D', 'G0gosqu1d.G0G0SQu1D', 'G0gosqu1d.GOG0squ1D_61074']:
    if name in weights:
        ref_bufs.append(weights[name])
        print(f"{name}: shape {weights[name].shape}")

reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)
print(f"Reference shape: {reference.shape}")
print(f"Reference range: [{reference.min():.4f}, {reference.max():.4f}]")

# Get permutation buffers
perm1 = weights['G0gosqu1d.goGosqUId']  # [3, 65536]
perm2 = weights['G0gosqu1d.GOg0SQUid']  # [3, 65536]
print(f"\nPermutation 1 shape: {perm1.shape}")
print(f"Permutation 2 shape: {perm2.shape}")

# Get convolution kernels
conv_keys = [k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2]
conv_keys.sort(key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
print(f"\nFound {len(conv_keys)} convolution kernels")

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']
print(f"Mean: {mean}")
print(f"Std: {std}")

# Get templates
templates = weights['G0gosqu1d.GoGosqU1d']
n_templates = templates.numel() // (3 * 256 * 256)
templates = templates.view(n_templates, 3, 256, 256)
print(f"\nTemplates shape: {templates.shape}")

# Get target digits
target_digits = weights['G0gosqu1d.G0gOSQU1d']
print(f"Target digits: {target_digits.tolist()}")

print("\n" + "=" * 60)
print("Strategy 1: Reference as direct pixel mapping")
print("=" * 60)

# View reference as [3, 256, 256] image
ref_as_image = reference.view(3, 256, 256)
print(f"Reference as image shape: {ref_as_image.shape}")
print(f"Range: [{ref_as_image.min():.4f}, {ref_as_image.max():.4f}]")

# Try un-normalizing (the reference might be normalized features)
# Original normalization: (x - mean) / std
# Inverse: x * std + mean
ref_unnorm = ref_as_image * std.view(3, 1, 1) + mean.view(3, 1, 1)
print(f"After un-norm range: [{ref_unnorm.min():.4f}, {ref_unnorm.max():.4f}]")

# Clamp to valid pixel range
ref_img_clamped = ref_unnorm.clamp(0, 1)
print(f"After clamp range: [{ref_img_clamped.min():.4f}, {ref_img_clamped.max():.4f}]")

# Save this interpretation
img_array = (ref_img_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_array).save('solution_direct.png')
print("Saved: solution_direct.png")

print("\n" + "=" * 60)
print("Strategy 2: Apply inverse permutation to reference")
print("=" * 60)

# The permutations might map input positions to output positions
# Try both permutations

ref_flat = reference.view(3, 65536)
print(f"Reference flattened: {ref_flat.shape}")

for perm_name, perm in [("perm1", perm1), ("perm2", perm2)]:
    # Create inverse permutation
    result = torch.zeros_like(ref_flat)
    for c in range(3):
        for i in range(65536):
            target_idx = perm[c, i].item()
            if 0 <= target_idx < 65536:
                result[c, i] = ref_flat[c, target_idx]

    result_img = result.view(3, 256, 256)

    # Un-normalize
    result_unnorm = result_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_clamped = result_unnorm.clamp(0, 1)

    img_array = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save(f'solution_{perm_name}_inverse.png')
    print(f"Saved: solution_{perm_name}_inverse.png (range [{result_clamped.min():.4f}, {result_clamped.max():.4f}])")

print("\n" + "=" * 60)
print("Strategy 3: Gather with permutation indices")
print("=" * 60)

for perm_name, perm in [("perm1", perm1), ("perm2", perm2)]:
    # Use gather operation
    result = torch.gather(ref_flat, 1, perm.long())
    result_img = result.view(3, 256, 256)

    result_unnorm = result_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_clamped = result_unnorm.clamp(0, 1)

    img_array = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save(f'solution_{perm_name}_gather.png')
    print(f"Saved: solution_{perm_name}_gather.png")

print("\n" + "=" * 60)
print("Strategy 4: Analyze convolution structure")
print("=" * 60)

# Load first few conv kernels
conv_matrices = []
for i, key in enumerate(conv_keys[:5]):
    kernel = weights[key]
    print(f"{key}: shape {kernel.shape}")
    if kernel.shape == (192, 192, 1, 1):
        conv_matrices.append(kernel.squeeze())

if conv_matrices:
    # Stack and analyze
    stacked = torch.stack(conv_matrices)
    print(f"Stacked conv matrices: {stacked.shape}")

    # Check if they form an invertible transformation
    combined = conv_matrices[0]
    for m in conv_matrices[1:]:
        combined = combined @ m

    print(f"Combined matrix shape: {combined.shape}")

    # Try to invert
    try:
        combined_inv = torch.linalg.inv(combined.float())
        print("Combined matrix is invertible!")

        # Apply inverse to reference features
        ref_192 = reference.view(192, 32*32)  # [192, 1024]
        inverted = combined_inv @ ref_192  # [192, 1024]
        inverted_img = inverted.view(192, 32, 32)

        # View as [3, 256, 256]
        inverted_as_img = inverted.view(3, 256, 256)
        inverted_unnorm = inverted_as_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
        inverted_clamped = inverted_unnorm.clamp(0, 1)

        img_array = (inverted_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
        Image.fromarray(img_array).save('solution_conv_inverse.png')
        print("Saved: solution_conv_inverse.png")
    except Exception as e:
        print(f"Could not invert: {e}")

print("\n" + "=" * 60)
print("Strategy 5: Template combination")
print("=" * 60)

# Maybe the solution is a specific combination of templates
# The target digits might indicate which templates to use

# Try using target digits as indices into templates
if len(target_digits) <= n_templates:
    combo = torch.zeros(3, 256, 256)
    for i, d in enumerate(target_digits):
        idx = int(d.item())
        if idx < n_templates:
            combo += templates[idx]

    combo = combo / len(target_digits)
    combo_unnorm = combo * std.view(3, 1, 1) + mean.view(3, 1, 1)
    combo_clamped = combo_unnorm.clamp(0, 1)

    img_array = (combo_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_array).save('solution_template_combo.png')
    print("Saved: solution_template_combo.png")

print("\n" + "=" * 60)
print("Strategy 6: Check template[10] (first >9 index)")
print("=" * 60)

# Maybe template 10 (or another specific template) is the answer
for i in range(min(15, n_templates)):
    t = templates[i]
    t_unnorm = t * std.view(3, 1, 1) + mean.view(3, 1, 1)
    t_clamped = t_unnorm.clamp(0, 1)

    # Check if this looks different
    variance = t.var().item()
    mean_val = t.mean().item()
    print(f"Template {i}: mean={mean_val:.6f}, var={variance:.8f}")

    if i == 10:
        img_array = (t_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
        Image.fromarray(img_array).save('solution_template10.png')
        print("Saved: solution_template10.png")

print("\n" + "=" * 60)
print("Strategy 7: XOR the 32 digits")
print("=" * 60)

# The 32 target digits might XOR to something meaningful
digits = target_digits.numpy().astype(int)
xor_result = 0
for d in digits:
    xor_result ^= d
print(f"XOR of all digits: {xor_result}")

# Maybe they encode coordinates or positions
print(f"Digits as pairs: {list(zip(digits[::2], digits[1::2]))}")

# Check if digits form a valid ASCII sequence with offset
for offset in range(48, 127):
    try:
        text = ''.join(chr(d + offset) for d in digits)
        if all(c.isprintable() for c in text):
            print(f"Offset {offset}: {text}")
    except:
        pass

print("\n" + "=" * 60)
print("Testing generated images")
print("=" * 60)
print("Run: python3 chal.py <image>.png")
