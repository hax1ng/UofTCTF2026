#!/usr/bin/env python3
"""
Create a composite image from digit examples using the target digit sequence.
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')
digits = weights['G0gosqu1d.G0gOSQU1d'].tolist()
print(f"Target digits: {digits}")
print(f"Number of digits: {len(digits)}")

# Load digit images
digit_imgs = []
for i in range(10):
    img = Image.open(f'examples/{i}.png').convert('L')
    digit_imgs.append(np.array(img))
    print(f"Digit {i}: shape {digit_imgs[i].shape}")

# Create composite images with different arrangements

# Method 1: 4x8 grid of 32 patches (each patch 64x32)
print("\n=== Method 1: 4x8 grid, patches 64x32 ===")
composite1 = np.zeros((256, 256), dtype=np.uint8)
for idx, d in enumerate(digits):
    row = idx // 8
    col = idx % 8
    # Resize digit to 64x32
    digit_resized = np.array(Image.fromarray(digit_imgs[d]).resize((32, 64), Image.BILINEAR))
    y_start = row * 64
    x_start = col * 32
    composite1[y_start:y_start+64, x_start:x_start+32] = digit_resized
Image.fromarray(composite1).convert('RGB').save('composite_4x8.png')
print("Saved composite_4x8.png")

# Method 2: 8x4 grid of 32 patches (each patch 32x64)
print("\n=== Method 2: 8x4 grid, patches 32x64 ===")
composite2 = np.zeros((256, 256), dtype=np.uint8)
for idx, d in enumerate(digits):
    row = idx // 4
    col = idx % 4
    # Resize digit to 64x32
    digit_resized = np.array(Image.fromarray(digit_imgs[d]).resize((64, 32), Image.BILINEAR))
    y_start = row * 32
    x_start = col * 64
    composite2[y_start:y_start+32, x_start:x_start+64] = digit_resized
Image.fromarray(composite2).convert('RGB').save('composite_8x4.png')
print("Saved composite_8x4.png")

# Method 3: Single row of all digits (32 patches of 8x256)
print("\n=== Method 3: Single row (32x8 patches) ===")
composite3 = np.zeros((256, 256), dtype=np.uint8)
for idx, d in enumerate(digits):
    digit_resized = np.array(Image.fromarray(digit_imgs[d]).resize((256, 8), Image.BILINEAR))
    y_start = idx * 8
    composite3[y_start:y_start+8, :] = digit_resized
Image.fromarray(composite3).convert('RGB').save('composite_rows.png')
print("Saved composite_rows.png")

# Method 4: Tiled 28x28 digits centered in 32x32 patches (8x4 grid)
print("\n=== Method 4: Centered 28x28 in 32x32 patches (8x4 grid) ===")
composite4 = np.zeros((256, 256), dtype=np.uint8)
for idx, d in enumerate(digits):
    row = idx // 8
    col = idx % 8
    # 28x28 digit centered in 32x32 patch
    patch = np.zeros((32, 32), dtype=np.uint8)
    patch[2:30, 2:30] = digit_imgs[d]
    y_start = row * 64  # 256/4 = 64 per row
    x_start = col * 32
    # Resize patch to 64x32 to fit
    patch_resized = np.array(Image.fromarray(patch).resize((32, 64), Image.BILINEAR))
    composite4[y_start:y_start+64, x_start:x_start+32] = patch_resized
Image.fromarray(composite4).convert('RGB').save('composite_centered.png')
print("Saved composite_centered.png")

# Method 5: Overlay all digits with weights based on frequency
print("\n=== Method 5: Weighted overlay ===")
from collections import Counter
digit_counts = Counter(digits)
print(f"Digit frequencies: {dict(digit_counts)}")

overlay = np.zeros((28, 28), dtype=np.float64)
for d, count in digit_counts.items():
    overlay += digit_imgs[d].astype(np.float64) * count
overlay = overlay / len(digits)
overlay = (overlay - overlay.min()) / (overlay.max() - overlay.min()) * 255
overlay_resized = np.array(Image.fromarray(overlay.astype(np.uint8)).resize((256, 256), Image.BILINEAR))
Image.fromarray(overlay_resized).convert('RGB').save('composite_overlay.png')
print("Saved composite_overlay.png")

# Method 6: Sequential blend - start with digit[0], blend in digit[1], etc.
print("\n=== Method 6: Sequential blend ===")
blend = np.zeros((28, 28), dtype=np.float64)
for i, d in enumerate(digits):
    alpha = 1.0 / (i + 1)
    blend = blend * (1 - alpha) + digit_imgs[d].astype(np.float64) * alpha
blend = (blend - blend.min()) / (blend.max() - blend.min()) * 255
blend_resized = np.array(Image.fromarray(blend.astype(np.uint8)).resize((256, 256), Image.BILINEAR))
Image.fromarray(blend_resized).convert('RGB').save('composite_blend.png')
print("Saved composite_blend.png")

# Method 7: Direct tiling without resizing (creates smaller image, then resize)
print("\n=== Method 7: Direct 28x28 tiling then resize ===")
# 32 digits in 8x4 grid = 224x112 image
small_composite = np.zeros((112, 224), dtype=np.uint8)
for idx, d in enumerate(digits):
    row = idx // 8
    col = idx % 8
    y_start = row * 28
    x_start = col * 28
    small_composite[y_start:y_start+28, x_start:x_start+28] = digit_imgs[d]
# Resize to 256x256
resized = np.array(Image.fromarray(small_composite).resize((256, 256), Image.BILINEAR))
Image.fromarray(resized).convert('RGB').save('composite_tiled_resized.png')
print("Saved composite_tiled_resized.png")

print("\n=== All composite images created ===")
