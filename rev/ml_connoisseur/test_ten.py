#!/usr/bin/env python3
"""
Create and test images representing "10" or related concepts.
"""

import numpy as np
from PIL import Image, ImageDraw, ImageFont
import subprocess
import os

def test_image(path):
    """Test an image with the model."""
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

# Load a nice font if available
try:
    font_large = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 120)
    font_medium = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf", 60)
    font_small = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 20)
except:
    font_large = ImageFont.load_default()
    font_medium = ImageFont.load_default()
    font_small = ImageFont.load_default()

tests = []

# Test 1: Large "10" centered
img = Image.new('RGB', (256, 256), (255, 255, 255))
draw = ImageDraw.Draw(img)
draw.text((40, 60), "10", fill=(0, 0, 0), font=font_large)
img.save('test_10_white.png')
tests.append('test_10_white.png')

# Test 2: Large "10" on gray
img = Image.new('RGB', (256, 256), (128, 128, 128))
draw = ImageDraw.Draw(img)
draw.text((40, 60), "10", fill=(255, 255, 255), font=font_large)
img.save('test_10_gray.png')
tests.append('test_10_gray.png')

# Test 3: Large "10" on black
img = Image.new('RGB', (256, 256), (0, 0, 0))
draw = ImageDraw.Draw(img)
draw.text((40, 60), "10", fill=(255, 255, 255), font=font_large)
img.save('test_10_black.png')
tests.append('test_10_black.png')

# Test 4: XOR result "10" (in various sizes)
img = Image.new('RGB', (256, 256), (0, 0, 0))
draw = ImageDraw.Draw(img)
draw.text((80, 80), "10", fill=(255, 255, 255), font=font_large)
img.save('test_xor_10.png')
tests.append('test_xor_10.png')

# Test 5: GoGoSquid related
img = Image.new('RGB', (256, 256), (128, 128, 128))
draw = ImageDraw.Draw(img)
draw.text((30, 100), "GOGOSQUID", fill=(255, 255, 255), font=font_small)
img.save('test_gogosquid.png')
tests.append('test_gogosquid.png')

# Test 6: Tong Nian
img = Image.new('RGB', (256, 256), (128, 128, 128))
draw = ImageDraw.Draw(img)
draw.text((50, 100), "TONG NIAN", fill=(255, 255, 255), font=font_small)
img.save('test_tongian.png')
tests.append('test_tongian.png')

# Test 7: Flag format hint
img = Image.new('RGB', (256, 256), (128, 128, 128))
draw = ImageDraw.Draw(img)
draw.text((50, 100), "uotctf", fill=(255, 255, 255), font=font_small)
img.save('test_uotctf.png')
tests.append('test_uotctf.png')

# Test 8: The digit string
digit_str = "51447734741138457499155791386312"
img = Image.new('RGB', (256, 256), (128, 128, 128))
draw = ImageDraw.Draw(img)
# Draw on multiple lines
for i in range(4):
    draw.text((30, 60 + i*30), digit_str[i*8:(i+1)*8], fill=(255, 255, 255), font=font_small)
img.save('test_digitstr.png')
tests.append('test_digitstr.png')

# Test 9: Binary representation of 10
img = Image.new('RGB', (256, 256), (0, 0, 0))
draw = ImageDraw.Draw(img)
draw.text((60, 100), "1010", fill=(255, 255, 255), font=font_large)
img.save('test_1010.png')
tests.append('test_1010.png')

# Test 10: Gradient image
arr = np.zeros((256, 256, 3), dtype=np.uint8)
for i in range(256):
    for j in range(256):
        arr[i, j] = [i, j, (i+j)//2]
Image.fromarray(arr).save('test_gradient.png')
tests.append('test_gradient.png')

print(f"Created {len(tests)} test images")
print("\nTesting each image...")

for test in tests:
    result = test_image(test)
    print(f"  {test}: {result}")
    if result == "you got it!":
        print(f"\n*** FOUND SOLUTION: {test} ***")
        break
