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

def rol8(val, n):
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xff

def ror8(val, n):
    n = n & 7
    return ((val >> n) | (val << (8 - n))) & 0xff

def nibble_swap(val):
    return ((val << 4) | (val >> 4)) & 0xff

print("Getting disassembly...")
result = subprocess.run(['objdump', '-d', 'checker_unpacked'], capture_output=True, text=True)
disasm = result.stdout

print("Extracting function bodies...")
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

print(f"Found {len(funcs)} functions")

def parse_transform(text):
    """Returns (operation, operand) tuple or None if parsing fails"""

    # Nibble swap
    if 'shl    $0x4,%eax' in text and 'shr    $0x4' in text:
        return ('nibble_swap', 0)

    # ror8
    if 'ror8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            return ('ror8', int(rot_match.group(1), 16))

    # rol8
    if 'rol8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            return ('rol8', int(rot_match.group(1), 16))

    # NOT
    if re.search(r'\tnot\s+%[er]?d[xl]', text):
        return ('not', 0)

    # NEG
    if re.search(r'\tneg\s+%[er]?d[xl]', text):
        return ('neg', 0)

    # IMUL - look for mov $const,%ecx followed by imul
    if '\timul' in text:
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx\n[^\n]*imul', text)
        if mul_match:
            return ('imul', int(mul_match.group(1), 16))
        # Try alternate pattern
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx', text)
        if mul_match:
            return ('imul', int(mul_match.group(1), 16))

    # rsub: mov $const,%edx; sub %ecx,%edx -> const - val
    if re.search(r'sub\s+%ecx,%edx', text):
        const_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx\n[^\n]*sub\s+%ecx', text)
        if const_match:
            return ('rsub', int(const_match.group(1), 16))

    # Multiply via shift: shl $0x6; add %ecx -> val * 65
    if re.search(r'shl\s+\$0x6,%eax', text) and re.search(r'add\s+%ecx,%eax', text):
        return ('mul', 65)

    # shl $0x6; sub %ecx -> val * 63
    if re.search(r'shl\s+\$0x6,%eax', text) and re.search(r'sub\s+%ecx,%eax', text):
        return ('mul', 63)

    # Complex multiply: shl $3, add, shl $3, add = val * 73
    if text.count('shl    $0x3') == 2 and text.count('add    %edx') >= 2:
        return ('mul', 73)

    # SUB via lea
    lea_sub = re.search(r'lea\s+-0x([0-9a-f]+)\(%rax\),%edx', text)
    if lea_sub:
        return ('sub', int(lea_sub.group(1), 16))

    # ADD via lea (check for destination pattern)
    lea_add = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%edx.*mov\s+%dl,\(%rax\)', text, re.DOTALL)
    if lea_add:
        return ('add', int(lea_add.group(1), 16))

    # Direct SUB on %edx or %dl
    sub_match = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if sub_match:
        return ('sub', int(sub_match.group(1), 16))

    # Direct ADD on %edx or %dl
    add_match = re.search(r'\tadd\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if add_match:
        return ('add', int(add_match.group(1), 16))

    # XOR
    xor_match = re.search(r'\txor\s+\$(0x[0-9a-f]+),%[er]?d[xl]', text)
    if xor_match:
        return ('xor', int(xor_match.group(1), 16))

    return None

def apply_transform(val, op, operand):
    """Apply forward transformation"""
    if op == 'nibble_swap':
        return nibble_swap(val)
    elif op == 'ror8':
        return ror8(val, operand)
    elif op == 'rol8':
        return rol8(val, operand)
    elif op == 'not':
        return (~val) & 0xff
    elif op == 'neg':
        return (-val) & 0xff
    elif op == 'imul':
        return (val * (operand & 0xff)) & 0xff
    elif op == 'mul':
        return (val * operand) & 0xff
    elif op == 'rsub':
        return (operand - val) & 0xff
    elif op == 'sub':
        return (val - operand) & 0xff
    elif op == 'add':
        return (val + operand) & 0xff
    elif op == 'xor':
        return val ^ (operand & 0xff)
    return val

# Parse all functions
func_data = []
parse_errors = 0

for i in range(5000):
    fname = f'f_{i}'
    if fname not in funcs:
        continue

    text = funcs[fname]

    # Skip memcmp
    if 'memcmp' in text:
        continue

    # Find offset
    offset = None
    offset_match = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl', text)
    if offset_match:
        offset = int(offset_match.group(1), 16)
    elif re.search(r'mov\s+-0x[0-9a-f]+\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
        offset = 0
    else:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%[a-z]+\),%[a-z]+', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)
        else:
            first_add = re.search(r'add\s+\$0x([0-9a-f]+),%rax', text)
            if first_add:
                offset = int(first_add.group(1), 16)

    if offset is None or offset >= 42:
        continue

    transform = parse_transform(text)
    if transform is None:
        parse_errors += 1
        if parse_errors <= 5:
            print(f"Parse error in {fname}:")
            print(text[:400])
        continue

    func_data.append((i, offset, transform[0], transform[1]))

print(f"Parsed {len(func_data)} transformations, {parse_errors} errors")

# Group by offset
offset_transforms = defaultdict(list)
for func_num, offset, op, operand in sorted(func_data, key=lambda x: x[0]):
    offset_transforms[offset].append((op, operand))

# Brute force each position
flag = ['?'] * 42

for offset in range(42):
    if offset not in offset_transforms:
        c = expected[offset]
        flag[offset] = chr(c) if 32 <= c < 127 else f'[{c:02x}]'
        continue

    transforms = offset_transforms[offset]
    expected_val = expected[offset]

    found = False
    for input_val in range(256):
        val = input_val
        for op, operand in transforms:
            val = apply_transform(val, op, operand)

        if val == expected_val:
            flag[offset] = chr(input_val) if 32 <= input_val < 127 else f'[{input_val:02x}]'
            found = True
            break

    if not found:
        print(f"No solution for offset {offset} (expected {hex(expected_val)}, {len(transforms)} transforms)")

print("\n=== RESULT ===")
print("Flag:", ''.join(flag))
print("\nExpected format: uoftctf{...}")
