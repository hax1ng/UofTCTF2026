#!/usr/bin/env python3
import subprocess
import re
from collections import defaultdict

# Expected array from binary
expected = bytes([
    0x65, 0xb6, 0x89, 0x60, 0xc2, 0x33, 0x04, 0xfb,
    0xcb, 0x37, 0xd1, 0xbc, 0x51, 0x1c, 0x89, 0x7b,
    0xb2, 0x6d, 0x34, 0xae, 0xae, 0xb4, 0x8f, 0x23,
    0x1f, 0x33, 0x0c, 0x5c, 0x12, 0xab, 0x51, 0x51,
    0x6d, 0x08, 0xc9, 0xd0, 0x6d, 0xe2, 0xf0, 0xfc,
    0x72, 0x40
])

# Known flag prefix
known_prefix = "uoftctf{"

print("Testing with known prefix 'uoftctf{'")
print(f"Expected values for prefix: {[hex(expected[i]) for i in range(8)]}")
print(f"Prefix ASCII values: {[hex(ord(c)) for c in known_prefix]}")

# Test: what happens when we transform 'u' (0x75) at position 0?
# According to the binary, position 0 should become expected[0] = 0x65

# Let's trace the actual transformations using the binary
# We can use gdb or just run the binary with controlled input

# Actually, let's verify by examining what value gives expected[0] when inverted

# For position 0, expected = 0x65 = 101
# If input was 'u' = 0x75 = 117, then transformations should turn 117 -> 101

print("\n=== Testing position 0 ===")
print(f"Input 'u' = 0x{ord('u'):02x} = {ord('u')}")
print(f"Expected = 0x{expected[0]:02x} = {expected[0]}")

# Let's also check what the binary actually outputs for known inputs
print("\n=== Running binary tests ===")

# Test with partial flag
import os
os.chdir('/home/kali/Downloads/UofTCTF2026/rev/symbol_of_hope')

# Create a 42-char test input
test_input = "uoftctf{" + "A" * 33 + "}"
print(f"Test input: {test_input}")
print(f"Test input length: {len(test_input)}")

proc = subprocess.run(['./checker_unpacked'], input=test_input + "\n", capture_output=True, text=True)
print(f"Output: {proc.stdout.strip()}")

# Try with known format
test2 = "uoftctf{AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA}"
print(f"\nTest 2: {test2}")
print(f"Test 2 length: {len(test2)}")
proc = subprocess.run(['./checker_unpacked'], input=test2 + "\n", capture_output=True, text=True)
print(f"Output: {proc.stdout.strip()}")
