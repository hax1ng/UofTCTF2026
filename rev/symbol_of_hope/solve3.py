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
            funcs[current_func] = '\n'.join(current_lines)
        current_func = match.group(1)
        current_lines = []
    elif current_func:
        current_lines.append(line)
        if '\tret' in line:
            funcs[current_func] = '\n'.join(current_lines)
            current_func = None
            current_lines = []

# Parse each function to extract transformation
# Returns list of (func_num, offset, operation, operand) in order of execution
transformations = []

for i in range(200):
    fname = f'f_{i}'
    if fname not in funcs:
        if i > 150:
            break
        continue

    text = funcs[fname]

    # Find offset
    offset = None

    # Pattern 1: add $0xNN,%rax then movzbl (%rax)
    offset_match = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl', text)
    if offset_match:
        offset = int(offset_match.group(1), 16)

    # Pattern 2: movzbl (%rax) with no add (offset 0)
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
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%rdx', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)

    if offset is None:
        print(f"Could not find offset for {fname}")
        continue

    # Determine operation
    op_found = False

    # Nibble swap: shl $0x4 followed by shr $0x4 and or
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

    # NOT: not %edx or not %dl
    elif re.search(r'\tnot\s+%[er]?d[xl]', text):
        transformations.append((i, offset, 'not', 0))
        op_found = True

    # NEG: neg %edx
    elif re.search(r'\tneg\s+%[er]?d[xl]', text):
        transformations.append((i, offset, 'neg', 0))
        op_found = True

    # IMUL with constant
    elif '\timul' in text:
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx', text)
        if mul_match:
            transformations.append((i, offset, 'imul', int(mul_match.group(1), 16)))
            op_found = True

    # sub %ecx,%edx with constant in edx: result = const - input
    elif re.search(r'mov\s+\$0x[0-9a-f]+,%edx\n[^\n]*sub\s+%ecx,%edx', text):
        const_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx', text)
        if const_match:
            transformations.append((i, offset, 'rsub', int(const_match.group(1), 16)))
            op_found = True

    # Multiply via shift+add: shl $0x6 then add %ecx (val*65)
    elif re.search(r'shl\s+\$0x6,%eax.*add\s+%ecx,%eax', text, re.DOTALL):
        transformations.append((i, offset, 'mul65', 0))
        op_found = True

    # lea -N(%rax),%edx for subtraction
    if not op_found:
        lea_sub = re.search(r'lea\s+-0x([0-9a-f]+)\(%rax\),%edx', text)
        if lea_sub:
            transformations.append((i, offset, 'sub', int(lea_sub.group(1), 16)))
            op_found = True

    # lea +N(%rax),%edx for addition
    if not op_found:
        lea_add = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%edx\n[^\n]*mov\s+-0x8\(%rbp\),%rax\n[^\n]*mov\s+%dl', text)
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
        print(f"Unknown operation in {fname}:")
        print(text[:500])

print(f"Found {len(transformations)} transformations")

# Group transformations by offset, preserving execution order
offset_transforms = {}
for func_num, offset, op, operand in sorted(transformations, key=lambda x: x[0]):
    if offset not in offset_transforms:
        offset_transforms[offset] = []
    offset_transforms[offset].append((op, operand))

# Debug: print transformations for first few offsets
for off in sorted(offset_transforms.keys())[:5]:
    print(f"Offset {off}: {offset_transforms[off]}")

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
    elif op == 'neg':
        return (256 - val) & 0xff  # -val mod 256
    elif op == 'ror8':
        return rol8(val, operand)
    elif op == 'rol8':
        return ror8(val, operand)
    elif op == 'sub':
        return (val + operand) & 0xff
    elif op == 'add':
        return (val - operand) & 0xff
    elif op == 'rsub':  # result = const - input, so input = const - result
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
        print(f"Could not reverse imul {mul} for val {val}")
        return None
    return val

# Reverse all transformations for each offset
flag = ['?'] * 42

for offset in range(42):
    if offset not in offset_transforms:
        flag[offset] = chr(expected[offset]) if 32 <= expected[offset] < 127 else f'[{expected[offset]:02x}]'
    else:
        val = expected[offset]
        transforms = offset_transforms[offset]
        # Reverse in opposite order
        for op, operand in reversed(transforms):
            result = reverse_transform(val, op, operand)
            if result is None:
                print(f"Failed at offset {offset}, op={op}, operand={operand}, val={val}")
                break
            val = result
        if val is not None:
            flag[offset] = chr(val) if 32 <= val < 127 else f'[{val:02x}]'

print("\nFlag:", ''.join(flag))
print("\nExpected start: uoftctf{")
print(f"Got start:      {''.join(flag[:8])}")

# Let's also verify by forward computation
print("\n--- Verification ---")
test_flag = ''.join(flag)
# Remove non-printable markers
clean_flag = test_flag.replace('[', '').replace(']', '')
