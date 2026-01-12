#!/usr/bin/env python3
import subprocess
import re
from collections import defaultdict

expected = bytes([
    0x65, 0xb6, 0x89, 0x60, 0xc2, 0x33, 0x04, 0xfb,
    0xcb, 0x37, 0xd1, 0xbc, 0x51, 0x1c, 0x89, 0x7b,
    0xb2, 0x6d, 0x34, 0xae, 0xae, 0xb4, 0x8f, 0x23,
    0x1f, 0x33, 0x0c, 0x5c, 0x12, 0xab, 0x51, 0x51,
    0x6d, 0x08, 0xc9, 0xd0, 0x6d, 0xe2, 0xf0, 0xfc,
    0x72, 0x40
])

result = subprocess.run(['objdump', '-d', 'checker_unpacked'], capture_output=True, text=True)
disasm = result.stdout

funcs = {}
current_func = None
current_lines = []

for line in disasm.split('\n'):
    match = re.match(r'^[0-9a-f]+ <(f_\d+)>:', line)
    if match:
        if current_func:
            funcs[current_func] = '\n'.join(current_lines)
        current_func = match.group(1)
        current_lines = []
    elif current_func:
        current_lines.append(line)
        if '\tret' in line:
            funcs[current_func] = '\n'.join(current_lines)
            current_func = None
            current_lines = []

# Find all functions operating on offset 0
print("Functions operating on offset 0:")
pos0_funcs = []

for i in range(5000):
    fname = f'f_{i}'
    if fname not in funcs:
        continue
    text = funcs[fname]

    if 'memcmp' in text:
        continue

    # Check if this function operates on offset 0
    # Offset 0 means: movzbl (%rax) without a prior add
    if re.search(r'mov\s+-0x[0-9a-f]+\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
        pos0_funcs.append((i, fname))
        if len(pos0_funcs) <= 5:
            print(f"\n=== {fname} ===")
            print(text[:600])

print(f"\nTotal functions on offset 0: {len(pos0_funcs)}")
print(f"Function indices: {[f[0] for f in pos0_funcs[:20]]}...")

# Now manually trace what happens to 'u' (0x75)
# through the first few functions
print("\n=== Manual trace ===")
val = ord('u')  # 0x75 = 117
print(f"Starting value: 0x{val:02x} ({val})")

# Let me get the first few functions for offset 0 and understand them
for i, (func_idx, fname) in enumerate(pos0_funcs[:10]):
    text = funcs[fname]
    print(f"\n{fname}:")

    # Detect operation
    if '\timul' in text:
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx', text)
        if mul_match:
            mul = int(mul_match.group(1), 16) & 0xff
            print(f"  IMUL by {mul}")
    elif 'ror8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            print(f"  ROR8 by {int(rot_match.group(1), 16)}")
    elif 'rol8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            print(f"  ROL8 by {int(rot_match.group(1), 16)}")
    elif re.search(r'\tnot\s+%', text):
        print("  NOT")
    elif re.search(r'\tneg\s+%', text):
        print("  NEG")
    elif re.search(r'\txor\s+\$', text):
        xor_match = re.search(r'\txor\s+\$(0x[0-9a-f]+)', text)
        if xor_match:
            print(f"  XOR with {xor_match.group(1)}")
    elif re.search(r'\tsub\s+\$', text):
        sub_match = re.search(r'\tsub\s+\$0x([0-9a-f]+)', text)
        if sub_match:
            print(f"  SUB {int(sub_match.group(1), 16)}")
    elif re.search(r'\tadd\s+\$', text):
        add_match = re.search(r'\tadd\s+\$0x([0-9a-f]+)', text)
        if add_match:
            print(f"  ADD {int(add_match.group(1), 16)}")
    elif 'lea    -0x' in text:
        lea_match = re.search(r'lea\s+-0x([0-9a-f]+)\(%rax\),%edx', text)
        if lea_match:
            print(f"  LEA SUB {int(lea_match.group(1), 16)}")
    elif 'lea    0x' in text:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%edx', text)
        if lea_match:
            print(f"  LEA ADD {int(lea_match.group(1), 16)}")
    else:
        print("  UNKNOWN:")
        print(text[:400])
