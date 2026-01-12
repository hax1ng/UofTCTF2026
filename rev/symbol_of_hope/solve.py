#!/usr/bin/env python3
import subprocess
import re

# Expected array from binary
expected = bytes([
    0x65, 0xb6, 0x89, 0x60, 0xc2, 0x33, 0x04, 0xfb,
    0xcb, 0x37, 0xd1, 0xbc, 0x51, 0x1c, 0x89, 0x7b,
    0xb2, 0x6d, 0x34, 0xae, 0xae, 0xb4, 0x8f, 0x23,
    0x1f, 0x33, 0x0c, 0x5c, 0x12, 0xab, 0x51, 0x51,
    0x6d, 0x08, 0xc9, 0xd0, 0x6d, 0xe2, 0xf0, 0xfc,
    0x72, 0x40
])

def rol8(val, n):
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xff

def ror8(val, n):
    n = n & 7
    return ((val >> n) | (val << (8 - n))) & 0xff

# Get disassembly
result = subprocess.run(['objdump', '-d', 'checker_unpacked'], capture_output=True, text=True)
disasm = result.stdout

# Parse all f_* functions
# Pattern for each function:
# - Finds offset via "add $0xNN,%rax"
# - Then applies operation: imul, ror8, rol8, not, sub, add, xor

# Extract function bodies
funcs = {}
current_func = None
current_lines = []

for line in disasm.split('\n'):
    match = re.match(r'^[0-9a-f]+ <(f_\d+)>:', line)
    if match:
        if current_func:
            funcs[current_func] = current_lines
        current_func = match.group(1)
        current_lines = []
    elif current_func:
        current_lines.append(line)
        if '\tret' in line:
            funcs[current_func] = current_lines
            current_func = None
            current_lines = []

# Parse each function to extract transformation
transformations = []  # List of (offset, operation, operand)

for i in range(100):
    fname = f'f_{i}'
    if fname not in funcs:
        break

    lines = funcs[fname]
    text = '\n'.join(lines)

    # Find offset
    offset_match = re.search(r'add\s+\$0x([0-9a-f]+),%rax', text)
    if not offset_match:
        offset_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rdx\),%rbx', text)

    if offset_match:
        offset = int(offset_match.group(1), 16)
    else:
        print(f"Could not find offset for {fname}")
        continue

    # Determine operation
    if 'call' in text and 'ror8' in text:
        # Find rotation amount
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            rot_amt = int(rot_match.group(1), 16)
            transformations.append((offset, 'ror8', rot_amt))
    elif 'call' in text and 'rol8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            rot_amt = int(rot_match.group(1), 16)
            transformations.append((offset, 'rol8', rot_amt))
    elif '\tnot' in text:
        transformations.append((offset, 'not', 0))
    elif '\timul' in text:
        # Find multiplier
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+|\-?[0-9]+),%ecx', text)
        if mul_match:
            mul_val = mul_match.group(1)
            if mul_val.startswith('0x'):
                mul_val = int(mul_val, 16)
                if mul_val > 0x7fffffff:  # Convert to signed
                    mul_val = mul_val - 0x100000000
            else:
                mul_val = int(mul_val)
            transformations.append((offset, 'imul', mul_val))
    elif re.search(r'\tsub\s+\$0x[0-9a-f]+,%[er]dx', text):
        sub_match = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]dx', text)
        if sub_match:
            sub_val = int(sub_match.group(1), 16)
            transformations.append((offset, 'sub', sub_val))
    elif re.search(r'\tadd\s+\$0x[0-9a-f]+,%[er]dx', text):
        # Need to distinguish from the offset add
        add_matches = re.findall(r'\tadd\s+\$0x([0-9a-f]+),%[er]dx', text)
        if len(add_matches) > 0:
            add_val = int(add_matches[-1], 16)
            transformations.append((offset, 'add', add_val))
    elif re.search(r'\txor\s+\$0x[0-9a-f]+,%[er]dx', text):
        xor_match = re.search(r'\txor\s+\$0x([0-9a-f]+),%[er]dx', text)
        if xor_match:
            xor_val = int(xor_match.group(1), 16)
            transformations.append((offset, 'xor', xor_val))
    else:
        print(f"Unknown operation in {fname}:")
        print(text[:500])

print(f"Found {len(transformations)} transformations")

# Group transformations by offset
offset_transforms = {}
for offset, op, operand in transformations:
    if offset not in offset_transforms:
        offset_transforms[offset] = []
    offset_transforms[offset].append((op, operand))

# Each character at offset gets ALL transformations applied in order
# We need to reverse them in reverse order

def mod_inverse(a, m=256):
    """Find modular multiplicative inverse"""
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def reverse_transform(val, op, operand):
    """Reverse a single transformation"""
    if op == 'not':
        return (~val) & 0xff
    elif op == 'ror8':
        return rol8(val, operand)  # Reverse of ror8 is rol8
    elif op == 'rol8':
        return ror8(val, operand)  # Reverse of rol8 is ror8
    elif op == 'sub':
        return (val + operand) & 0xff
    elif op == 'add':
        return (val - operand) & 0xff
    elif op == 'xor':
        return val ^ operand
    elif op == 'imul':
        # Need to find modular inverse
        mul = operand & 0xff
        inv = mod_inverse(mul)
        if inv:
            return (val * inv) & 0xff
        else:
            # Try brute force
            for x in range(256):
                if ((x * mul) & 0xff) == val:
                    return x
            print(f"Could not reverse imul {operand} for val {val}")
            return None
    return val

# Reverse all transformations for each offset
flag = ['?'] * 42

for offset in range(42):
    if offset not in offset_transforms:
        # No transformation, character stays the same
        flag[offset] = chr(expected[offset])
    else:
        val = expected[offset]
        # Apply reverse transformations in reverse order
        transforms = offset_transforms[offset]
        for op, operand in reversed(transforms):
            val = reverse_transform(val, op, operand)
            if val is None:
                print(f"Failed at offset {offset}")
                break
        if val is not None:
            flag[offset] = chr(val) if 32 <= val < 127 else f'[{val:02x}]'

print("Flag:", ''.join(flag))
