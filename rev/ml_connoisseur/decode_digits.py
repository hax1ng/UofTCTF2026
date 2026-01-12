#!/usr/bin/env python3
"""
Try different interpretations of the 32 target digits.
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')
target_digits = weights['G0gosqu1d.G0gOSQU1d'].numpy().astype(int)

print("Target digits:", target_digits)
print("As string:", ''.join(str(d) for d in target_digits))
print()

# Try various interpretations

print("=" * 60)
print("Interpretation 1: Pairs as decimal values")
print("=" * 60)
pairs = []
for i in range(0, 32, 2):
    val = target_digits[i] * 10 + target_digits[i+1]
    pairs.append(val)
print("Pairs:", pairs)
print("As ASCII:", ''.join(chr(p) if 32 <= p < 127 else '?' for p in pairs))

print("\n" + "=" * 60)
print("Interpretation 2: Add constant to get ASCII")
print("=" * 60)
for offset in [48, 65, 97]:  # '0', 'A', 'a'
    result = ''.join(chr(d + offset) for d in target_digits)
    print(f"  Offset {offset}: {result}")

print("\n" + "=" * 60)
print("Interpretation 3: Phone keypad (T9)")
print("=" * 60)
# T9: 2=ABC, 3=DEF, 4=GHI, 5=JKL, 6=MNO, 7=PQRS, 8=TUV, 9=WXYZ, 0=space, 1=special
t9 = {
    0: ' ', 1: '!', 2: 'A', 3: 'D', 4: 'G', 5: 'J', 6: 'M', 7: 'P', 8: 'T', 9: 'W'
}
result = ''.join(t9.get(d, '?') for d in target_digits)
print(f"  T9 mapping: {result}")

print("\n" + "=" * 60)
print("Interpretation 4: Binary encoding (groups of 4)")
print("=" * 60)
# Maybe each group of 4 digits encodes a value
for group_size in [4, 8]:
    values = []
    for i in range(0, 32, group_size):
        val = 0
        for j in range(group_size):
            if i+j < 32:
                val = val * 10 + target_digits[i+j]
        values.append(val)
    print(f"  Groups of {group_size}: {values}")

print("\n" + "=" * 60)
print("Interpretation 5: XOR accumulation")
print("=" * 60)
xor_result = 0
for d in target_digits:
    xor_result ^= d
print(f"  XOR of all: {xor_result}")

# Running XOR
running = [target_digits[0]]
for i in range(1, len(target_digits)):
    running.append(running[-1] ^ target_digits[i])
print(f"  Running XOR: {running}")

print("\n" + "=" * 60)
print("Interpretation 6: Differences between consecutive digits")
print("=" * 60)
diffs = [target_digits[i+1] - target_digits[i] for i in range(len(target_digits)-1)]
print(f"  Differences: {diffs}")

print("\n" + "=" * 60)
print("Interpretation 7: Sum patterns")
print("=" * 60)
total = sum(target_digits)
print(f"  Sum: {total}")
print(f"  Average: {total / len(target_digits):.2f}")

# Pairs sum
pair_sums = [target_digits[i] + target_digits[i+1] for i in range(0, 32, 2)]
print(f"  Pair sums: {pair_sums}")

print("\n" + "=" * 60)
print("Interpretation 8: As coordinates")
print("=" * 60)
# Maybe pairs are (x, y) coordinates
coords = [(target_digits[i], target_digits[i+1]) for i in range(0, 32, 2)]
print(f"  As (x,y) pairs: {coords}")

# Create an image based on these coordinates
img = np.zeros((10, 10), dtype=np.uint8)
for x, y in coords:
    if 0 <= x < 10 and 0 <= y < 10:
        img[y, x] = 255
print("  Pattern (10x10):")
for row in img:
    print("  ", ''.join('█' if v else '.' for v in row))

print("\n" + "=" * 60)
print("Interpretation 9: Flag format hints")
print("=" * 60)
# The flag format is uotctf{...}
# What if the digits spell something related?

# Check if any well-known sequences
import hashlib
digit_str = ''.join(str(d) for d in target_digits)

# Check MD5 prefix
print(f"  Digit string: {digit_str}")
print(f"  MD5: {hashlib.md5(digit_str.encode()).hexdigest()}")
print(f"  SHA1: {hashlib.sha1(digit_str.encode()).hexdigest()}")

# Check if it's base of some calculation
as_int = int(digit_str)
print(f"  As integer: {as_int}")
print(f"  Sqrt: {int(as_int ** 0.5)}")

print("\n" + "=" * 60)
print("Interpretation 10: Image pixel values")
print("=" * 60)
# Create a 32x32 image where each row is filled with the corresponding digit's gray level
img = np.zeros((32, 32), dtype=np.uint8)
for i, d in enumerate(target_digits):
    row = i
    col_start = 0
    gray = int(d * 25.5)  # 0-9 -> 0-229
    img[row, :] = gray

Image.fromarray(img).resize((256, 256), Image.NEAREST).save('digit_rows.png')
print("  Saved digit_rows.png (32 rows, each with digit's gray level)")

# Also try columns
img2 = np.zeros((32, 32), dtype=np.uint8)
for i, d in enumerate(target_digits):
    col = i
    gray = int(d * 25.5)
    img2[:, col] = gray

Image.fromarray(img2).resize((256, 256), Image.NEAREST).save('digit_cols.png')
print("  Saved digit_cols.png (32 cols, each with digit's gray level)")

print("\n" + "=" * 60)
print("Interpretation 11: Template selection pattern")
print("=" * 60)
# Maybe select specific templates based on pattern
templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)

# For each of 32 positions, maybe we use template at index based on digit
# Pattern 1: digit directly (mod 120)
selected = [templates[d] for d in target_digits]
combo = torch.stack(selected).mean(dim=0)  # Average them
combo_norm = (combo - combo.min()) / (combo.max() - combo.min() + 1e-8)
img_arr = (combo_norm.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_arr).save('template_select_direct.png')
print("  Saved template_select_direct.png")

# Pattern 2: digit + position * 10 (if in range)
selected2 = []
for i, d in enumerate(target_digits):
    idx = d + i * 3  # Spread across templates
    if idx < 120:
        selected2.append(templates[idx])
if selected2:
    combo2 = torch.stack(selected2).mean(dim=0)
    combo2_norm = (combo2 - combo2.min()) / (combo2.max() - combo2.min() + 1e-8)
    img_arr = (combo2_norm.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_arr).save('template_select_spread.png')
    print("  Saved template_select_spread.png")
