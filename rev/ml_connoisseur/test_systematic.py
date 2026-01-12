#!/usr/bin/env python3
"""
Systematic testing of various image patterns to find the solution.
"""

import torch
import numpy as np
from PIL import Image, ImageDraw, ImageFont
import subprocess
import os

def create_image(arr):
    """Convert tensor/array to PIL image."""
    if isinstance(arr, torch.Tensor):
        arr = arr.numpy()
    if arr.ndim == 3:  # CHW to HWC
        arr = arr.transpose(1, 2, 0)
    arr = (arr * 255).clip(0, 255).astype(np.uint8)
    return Image.fromarray(arr)

def test_image(path):
    """Test an image with the model."""
    result = subprocess.run(
        ['python3', 'chal.py', path],
        capture_output=True,
        text=True,
        timeout=120
    )
    output = result.stdout.strip().split('\n')[-1]
    return output

# Load weights for reference
weights = torch.load('weights.pt', map_location='cpu')
mean = weights['G0gosqu1d.g0G0sQU1d'].numpy()  # [0.45, 0.45, 0.45]
std = weights['G0gosqu1d.gog0sqU1d'].numpy()   # [0.2, 0.2, 0.2]

# Get templates
templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)

# Get target digits
target_digits = weights['G0gosqu1d.G0gOSQU1d'].numpy()
print(f"Target digits: {target_digits}")
print(f"As string: {''.join(str(int(d)) for d in target_digits)}")

print("\n" + "=" * 60)
print("Testing specific patterns")
print("=" * 60)

tests = []

# Test 1: Solid gray at mean value
gray_val = int(mean[0] * 255)
img = Image.new('RGB', (256, 256), (gray_val, gray_val, gray_val))
img.save('test_gray_mean.png')
tests.append('test_gray_mean.png')

# Test 2: All zeros (black)
img = Image.new('RGB', (256, 256), (0, 0, 0))
img.save('test_black.png')
tests.append('test_black.png')

# Test 3: All ones (white)
img = Image.new('RGB', (256, 256), (255, 255, 255))
img.save('test_white.png')
tests.append('test_white.png')

# Test 4: Gray at 0.5
img = Image.new('RGB', (256, 256), (128, 128, 128))
img.save('test_gray128.png')
tests.append('test_gray128.png')

# Test 5: Template 0 raw (no normalization)
t0 = templates[0]
t0_img = (t0 + 0.5).clamp(0, 1)  # Shift from [-0.5, 0.5] to [0, 1]
create_image(t0_img).save('test_template0_shifted.png')
tests.append('test_template0_shifted.png')

# Test 6: Mean of all templates
mean_template = templates.mean(dim=0)
mean_template_img = (mean_template + 0.5).clamp(0, 1)
create_image(mean_template_img).save('test_template_mean.png')
tests.append('test_template_mean.png')

# Test 7: Text image with the digit string
digit_str = ''.join(str(int(d)) for d in target_digits)
img = Image.new('RGB', (256, 256), (128, 128, 128))
draw = ImageDraw.Draw(img)
# Draw text smaller to fit
try:
    font = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 12)
except:
    font = ImageFont.load_default()
# Center the text
draw.text((10, 118), digit_str, fill=(255, 255, 255), font=font)
img.save('test_digit_string.png')
tests.append('test_digit_string.png')

# Test 8: Create an image where each position corresponds to target digit
# Use 32 8x8 blocks, each showing the digit
img = Image.new('RGB', (256, 256), (128, 128, 128))
draw = ImageDraw.Draw(img)
for i, d in enumerate(target_digits):
    row = i // 8
    col = i % 8
    x = col * 32 + 8
    y = row * 32 + 8
    draw.text((x, y), str(int(d)), fill=(255, 255, 255))
img.save('test_digit_grid.png')
tests.append('test_digit_grid.png')

# Test 9: QR-like pattern from digits
# Each digit determines pixel intensity in a pattern
img_arr = np.zeros((256, 256, 3), dtype=np.uint8)
for i, d in enumerate(target_digits):
    row_start = (i // 8) * 32
    col_start = (i % 8) * 32
    intensity = int(d * 25.5)  # 0-9 maps to 0-229
    img_arr[row_start:row_start+32, col_start:col_start+32] = intensity
Image.fromarray(img_arr).save('test_digit_blocks.png')
tests.append('test_digit_blocks.png')

# Test 10: Maybe template index = digit
# Use templates 5, 1, 4, 4, 7, 7, ... (first 10 by target digit)
combo = torch.zeros(3, 256, 256)
for i, d in enumerate(target_digits[:10]):
    combo += templates[int(d)]
combo = combo / 10
combo_img = (combo + 0.5).clamp(0, 1)
create_image(combo_img).save('test_template_by_digit.png')
tests.append('test_template_by_digit.png')

print(f"\nGenerated {len(tests)} test images")

# Run tests
print("\nTesting images (this may take a while)...")
for test_path in tests:
    try:
        result = test_image(test_path)
        print(f"  {test_path}: {result}")
        if result == "you got it!":
            print(f"\n*** FOUND SOLUTION: {test_path} ***")
            break
    except Exception as e:
        print(f"  {test_path}: ERROR - {e}")

print("\n" + "=" * 60)
print("Additional tests: Template variations")
print("=" * 60)

# Test templates 10, 11, 12 (higher indices)
for i in [10, 11, 12, 15, 20, 50, 100, 119]:
    if i < 120:
        t = templates[i]
        t_img = (t + 0.5).clamp(0, 1)
        path = f'test_template{i}.png'
        create_image(t_img).save(path)
        try:
            result = test_image(path)
            print(f"  template_{i}: {result}")
            if result == "you got it!":
                print(f"\n*** FOUND SOLUTION: template {i} ***")
                break
        except Exception as e:
            print(f"  template_{i}: ERROR - {e}")
