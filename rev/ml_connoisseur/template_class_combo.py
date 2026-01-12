#!/usr/bin/env python3
"""
Try combining templates based on digit class interpretation.
120 templates = 10 digit classes * 12 samples per class
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')
templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)
target_digits = weights['G0gosqu1d.G0gOSQU1d'].numpy().astype(int)
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']

print(f"Target digits: {target_digits}")
print(f"120 templates = 10 classes x 12 samples")

def save_normalized(tensor, name):
    t = tensor.clone()
    t = (t - t.min()) / (t.max() - t.min() + 1e-8)
    img = (t.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img).save(name)

def save_denormalized(tensor, name):
    t = tensor.clone()
    t = t * std.view(3, 1, 1) + mean.view(3, 1, 1)
    t = t.clamp(0, 1)
    img = (t.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img).save(name)

print("\n" + "=" * 60)
print("Strategy 1: Use template at index digit * 12 + position")
print("=" * 60)

combo = torch.zeros(3, 256, 256)
for pos, digit in enumerate(target_digits):
    if pos < 12:  # Only use first 12 positions
        idx = digit * 12 + pos
        if idx < 120:
            combo += templates[idx]
            print(f"  Position {pos}, digit {digit} -> template {idx}")

combo = combo / min(12, len(target_digits))
save_normalized(combo, 'combo_class_pos.png')
save_denormalized(combo, 'combo_class_pos_denorm.png')
print("Saved: combo_class_pos.png, combo_class_pos_denorm.png")

print("\n" + "=" * 60)
print("Strategy 2: Use first sample from each digit's class")
print("=" * 60)

combo2 = torch.zeros(3, 256, 256)
for digit in target_digits:
    idx = digit * 12  # First sample of digit class
    if idx < 120:
        combo2 += templates[idx]

combo2 = combo2 / len(target_digits)
save_normalized(combo2, 'combo_first_sample.png')
save_denormalized(combo2, 'combo_first_sample_denorm.png')
print("Saved: combo_first_sample.png, combo_first_sample_denorm.png")

print("\n" + "=" * 60)
print("Strategy 3: One template per digit occurrence")
print("=" * 60)

# Count occurrences of each digit
from collections import Counter
digit_counts = Counter(target_digits)
print(f"Digit counts: {dict(digit_counts)}")

combo3 = torch.zeros(3, 256, 256)
for digit, count in digit_counts.items():
    # Use template at index digit * 12 + count - 1
    idx = digit * 12 + min(count - 1, 11)
    combo3 += templates[idx] * count

combo3 = combo3 / len(target_digits)
save_normalized(combo3, 'combo_count_weighted.png')
save_denormalized(combo3, 'combo_count_weighted_denorm.png')
print("Saved: combo_count_weighted.png")

print("\n" + "=" * 60)
print("Strategy 4: Build 32 patches from templates")
print("=" * 60)

# Create a 256x256 image from 32 8x8 blocks
# Each block uses the template corresponding to that digit
result = torch.zeros(3, 256, 256)
block_h, block_w = 32, 64  # 8 rows x 4 cols of 32x64 blocks

for i, digit in enumerate(target_digits):
    row = i // 4
    col = i % 4

    y_start = row * 32
    x_start = col * 64

    # Use template[digit] and extract a portion
    t = templates[digit * 12]  # Use first sample of digit's class

    # Fill this block with a portion of the template
    result[:, y_start:y_start+32, x_start:x_start+64] = t[:, y_start:y_start+32, x_start:x_start+64]

save_normalized(result, 'combo_patches_32.png')
save_denormalized(result, 'combo_patches_32_denorm.png')
print("Saved: combo_patches_32.png")

print("\n" + "=" * 60)
print("Strategy 5: Direct index - template[i] for digit[i]")
print("=" * 60)

# Maybe template index IS the output digit
combo5 = torch.zeros(3, 256, 256)
for i, digit in enumerate(target_digits):
    combo5 += templates[digit]  # Use template directly indexed by digit

combo5 = combo5 / len(target_digits)
save_normalized(combo5, 'combo_direct_digit.png')
save_denormalized(combo5, 'combo_direct_digit_denorm.png')
print("Saved: combo_direct_digit.png")

print("\n" + "=" * 60)
print("Strategy 6: Sum with sign based on digit parity")
print("=" * 60)

combo6 = torch.zeros(3, 256, 256)
for i, digit in enumerate(target_digits):
    sign = 1 if digit % 2 == 0 else -1
    combo6 += sign * templates[digit]

combo6 = combo6 / len(target_digits)
save_normalized(combo6, 'combo_signed.png')
save_denormalized(combo6, 'combo_signed_denorm.png')
print("Saved: combo_signed.png")

print("\n" + "=" * 60)
print("Strategy 7: Unique template selection")
print("=" * 60)

# Use unique index for each position
combo7 = torch.zeros(3, 256, 256)
used_indices = set()
for i, digit in enumerate(target_digits):
    base_idx = digit * 12
    # Find unused template from this class
    for offset in range(12):
        idx = base_idx + offset
        if idx not in used_indices and idx < 120:
            combo7 += templates[idx]
            used_indices.add(idx)
            break

combo7 = combo7 / len(used_indices)
save_normalized(combo7, 'combo_unique.png')
save_denormalized(combo7, 'combo_unique_denorm.png')
print(f"Saved: combo_unique.png (used {len(used_indices)} templates)")

print("\nGenerated combination images")
