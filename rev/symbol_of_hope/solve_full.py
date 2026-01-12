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

# Parse each function to extract transformation
transformations = []  # List of (func_num, offset, operation, operand)
errors = 0

for i in range(5000):
    fname = f'f_{i}'
    if fname not in funcs:
        continue

    text = funcs[fname]

    # Skip the final memcmp function
    if 'memcmp' in text:
        continue

    # Find offset
    offset = None

    # Pattern 1: add $0xNN,%rax then movzbl
    offset_match = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl', text)
    if offset_match:
        offset = int(offset_match.group(1), 16)

    # Pattern 2: movzbl (%rax) with no prior add (offset 0)
    if offset is None:
        if re.search(r'mov\s+-0x8\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
            offset = 0

    # Pattern 3: lea 0xNN(%rdx),%rbx
    if offset is None:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rdx\),%rbx', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)

    # Pattern 4: lea 0xNN(%rax),%rdx
    if offset is None:
        lea_match = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl\s+\(%rax\),%ecx\n[^\n]*mov[^\n]*\n[^\n]*lea\s+0x([0-9a-f]+)\(%rax\),%rdx', text)
        if lea_match:
            offset = int(lea_match.group(2), 16)

    if offset is None:
        # Try another pattern: just the first add
        first_add = re.search(r'add\s+\$0x([0-9a-f]+),%rax', text)
        if first_add:
            offset = int(first_add.group(1), 16)

    if offset is None:
        errors += 1
        if errors < 5:
            print(f"Could not find offset for {fname}")
        continue

    # Determine operation
    op_found = False

    # Nibble swap
    if 'shl    $0x4,%eax' in text and 'shr    $0x4' in text:
        transformations.append((i, offset, 'nibble_swap', 0))
        op_found = True

    # ror8/rol8 calls
    elif 'call' in text and 'ror8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            transformations.append((i, offset, 'ror8', int(rot_match.group(1), 16)))
            op_found = True

    elif 'call' in text and 'rol8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            transformations.append((i, offset, 'rol8', int(rot_match.group(1), 16)))
            op_found = True

    # NOT
    elif re.search(r'\tnot\s+%[er]?d[xl]', text):
        transformations.append((i, offset, 'not', 0))
        op_found = True

    # NEG
    elif re.search(r'\tneg\s+%[er]?d[xl]', text):
        transformations.append((i, offset, 'neg', 0))
        op_found = True

    # IMUL
    elif '\timul' in text:
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx', text)
        if mul_match:
            transformations.append((i, offset, 'imul', int(mul_match.group(1), 16)))
            op_found = True

    # rsub: result = const - input
    elif re.search(r'mov\s+\$0x[0-9a-f]+,%edx\n[^\n]*sub\s+%ecx,%edx', text):
        const_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx', text)
        if const_match:
            transformations.append((i, offset, 'rsub', int(const_match.group(1), 16)))
            op_found = True

    # Multiply via shift+add (val*65)
    elif re.search(r'shl\s+\$0x6,%eax.*add\s+%ecx,%eax', text, re.DOTALL):
        transformations.append((i, offset, 'mul65', 0))
        op_found = True

    # lea -N for subtraction
    if not op_found:
        lea_sub = re.search(r'lea\s+-0x([0-9a-f]+)\(%rax\),%edx', text)
        if lea_sub:
            transformations.append((i, offset, 'sub', int(lea_sub.group(1), 16)))
            op_found = True

    # lea +N for addition (at end of function)
    if not op_found:
        lea_add = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%edx\n[^\n]*mov[^\n]*\n[^\n]*mov\s+%dl,\(%rax\)', text)
        if lea_add:
            transformations.append((i, offset, 'add', int(lea_add.group(1), 16)))
            op_found = True

    # Direct SUB
    if not op_found:
        sub_match = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
        if sub_match:
            transformations.append((i, offset, 'sub', int(sub_match.group(1), 16)))
            op_found = True

    # Direct ADD
    if not op_found:
        add_match = re.search(r'\tadd\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
        if add_match:
            transformations.append((i, offset, 'add', int(add_match.group(1), 16)))
            op_found = True

    # XOR
    if not op_found:
        xor_match = re.search(r'\txor\s+\$(0x[0-9a-f]+),%[er]?d[xl]', text)
        if xor_match:
            transformations.append((i, offset, 'xor', int(xor_match.group(1), 16)))
            op_found = True

    if not op_found:
        errors += 1
        if errors < 10:
            print(f"Unknown operation in {fname}")

print(f"Found {len(transformations)} transformations, {errors} errors")

# Group by offset, keeping order
offset_transforms = defaultdict(list)
for func_num, offset, op, operand in sorted(transformations, key=lambda x: x[0]):
    offset_transforms[offset].append((op, operand))

# Count transformations per offset
counts = {off: len(transforms) for off, transforms in offset_transforms.items()}
print(f"Transformations per offset: min={min(counts.values())}, max={max(counts.values())}, avg={sum(counts.values())//len(counts)}")

def mod_inverse(a, m=256):
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None

def reverse_transform(val, op, operand):
    if op == 'not':
        return (~val) & 0xff
    elif op == 'neg':
        return (256 - val) & 0xff
    elif op == 'ror8':
        return rol8(val, operand)
    elif op == 'rol8':
        return ror8(val, operand)
    elif op == 'sub':
        return (val + operand) & 0xff
    elif op == 'add':
        return (val - operand) & 0xff
    elif op == 'rsub':
        return (operand - val) & 0xff
    elif op == 'xor':
        return val ^ (operand & 0xff)
    elif op == 'nibble_swap':
        return nibble_swap(val)
    elif op == 'mul65':
        inv = mod_inverse(65)
        if inv:
            return (val * inv) & 0xff
        for x in range(256):
            if ((x * 65) & 0xff) == val:
                return x
        return None
    elif op == 'imul':
        mul = operand & 0xff
        inv = mod_inverse(mul)
        if inv:
            return (val * inv) & 0xff
        for x in range(256):
            if ((x * mul) & 0xff) == val:
                return x
        return None
    return val

# Reverse transformations
flag = ['?'] * 42

for offset in range(42):
    if offset not in offset_transforms:
        flag[offset] = chr(expected[offset]) if 32 <= expected[offset] < 127 else f'[{expected[offset]:02x}]'
    else:
        val = expected[offset]
        transforms = offset_transforms[offset]
        for op, operand in reversed(transforms):
            result = reverse_transform(val, op, operand)
            if result is None:
                print(f"Failed at offset {offset}")
                break
            val = result
        if val is not None:
            flag[offset] = chr(val) if 32 <= val < 127 else f'[{val:02x}]'

print("\n=== RESULT ===")
print("Flag:", ''.join(flag))
print("\nExpected start: uoftctf{")
print(f"Got start:      {''.join(flag[:8])}")
