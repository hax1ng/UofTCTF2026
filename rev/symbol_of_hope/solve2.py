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

def nibble_swap(val):
    return ((val << 4) | (val >> 4)) & 0xff

# Get disassembly
result = subprocess.run(['objdump', '-d', 'checker_unpacked'], capture_output=True, text=True)
disasm = result.stdout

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

for i in range(200):
    fname = f'f_{i}'
    if fname not in funcs:
        if i > 100:
            break
        continue

    lines = funcs[fname]
    text = '\n'.join(lines)

    # Find offset - more robust parsing
    offset = None

    # Pattern 1: add $0xNN,%rax then movzbl (%rax)
    offset_match = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl\s+\(%rax\)', text)
    if offset_match:
        offset = int(offset_match.group(1), 16)

    # Pattern 2: movzbl (%rax) directly (offset 0)
    if offset is None and re.search(r'mov\s+%rdi,-0x8\(%rbp\)\n[^\n]*mov\s+-0x8\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
        offset = 0

    # Pattern 3: lea 0xNN(%rdx),%rbx (for ror8/rol8 calls)
    if offset is None:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rdx\),%rbx', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)

    # Pattern 4: lea 0xNN(%rax),%rdx
    if offset is None:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%rdx', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)

    if offset is None:
        print(f"Could not find offset for {fname}")
        continue

    # Determine operation
    op_found = False

    # Check for nibble swap: shl $0x4 followed by shr $0x4 and or
    if 'shl    $0x4,%eax' in text and 'shr    $0x4,%al' in text:
        transformations.append((offset, 'nibble_swap', 0))
        op_found = True

    # Check for ror8/rol8 calls
    elif 'call' in text and 'ror8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            rot_amt = int(rot_match.group(1), 16)
            transformations.append((offset, 'ror8', rot_amt))
            op_found = True

    elif 'call' in text and 'rol8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            rot_amt = int(rot_match.group(1), 16)
            transformations.append((offset, 'rol8', rot_amt))
            op_found = True

    # Check for NOT
    elif re.search(r'\tnot\s+%[er]dx', text):
        transformations.append((offset, 'not', 0))
        op_found = True

    # Check for IMUL with constant
    elif '\timul' in text:
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx', text)
        if mul_match:
            mul_val = int(mul_match.group(1), 16)
            transformations.append((offset, 'imul', mul_val))
            op_found = True

    # Check for multiply via shift+add: shl $0x6 then add %ecx (= val*65)
    elif re.search(r'shl\s+\$0x6,%eax.*add\s+%ecx,%eax', text, re.DOTALL):
        transformations.append((offset, 'mul65', 0))
        op_found = True

    # Check for SUB via lea -N(%rax)
    elif not op_found:
        lea_sub = re.search(r'lea\s+-0x([0-9a-f]+)\(%rax\),%edx', text)
        if lea_sub:
            sub_val = int(lea_sub.group(1), 16)
            transformations.append((offset, 'sub', sub_val))
            op_found = True

    # Check for direct SUB
    if not op_found:
        sub_match = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]dx', text)
        if sub_match:
            sub_val = int(sub_match.group(1), 16)
            transformations.append((offset, 'sub', sub_val))
            op_found = True

    # Check for ADD
    if not op_found:
        # Look for add to %edx or %dl (not the offset add to %rax)
        add_match = re.search(r'\tadd\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
        if add_match:
            add_val = int(add_match.group(1), 16)
            transformations.append((offset, 'add', add_val))
            op_found = True

    # Check for XOR
    if not op_found:
        xor_match = re.search(r'\txor\s+\$0x([0-9a-f]+),%[er]dx', text)
        if xor_match:
            xor_val = int(xor_match.group(1), 16)
            transformations.append((offset, 'xor', xor_val))
            op_found = True

    if not op_found:
        print(f"Unknown operation in {fname}:")
        print(text[:400])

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
    elif op == 'nibble_swap':
        return nibble_swap(val)  # Nibble swap is its own inverse
    elif op == 'mul65':
        # val = input * 65 (mod 256)
        # Find modular inverse of 65 mod 256
        inv = mod_inverse(65)
        if inv:
            return (val * inv) & 0xff
        else:
            for x in range(256):
                if ((x * 65) & 0xff) == val:
                    return x
    elif op == 'imul':
        mul = operand & 0xff
        inv = mod_inverse(mul)
        if inv:
            return (val * inv) & 0xff
        else:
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
        flag[offset] = chr(expected[offset]) if 32 <= expected[offset] < 127 else f'[{expected[offset]:02x}]'
    else:
        val = expected[offset]
        # Apply reverse transformations in reverse order
        transforms = offset_transforms[offset]
        for op, operand in reversed(transforms):
            result = reverse_transform(val, op, operand)
            if result is None:
                print(f"Failed at offset {offset}")
                break
            val = result
        if val is not None:
            flag[offset] = chr(val) if 32 <= val < 127 else f'[{val:02x}]'

print("Flag:", ''.join(flag))

# Verify against known flag format
print("\nExpected start: uoftctf{")
print(f"Got start:      {''.join(flag[:8])}")
