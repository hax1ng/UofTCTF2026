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

def rol8(val, n):
    n = n & 7
    return ((val << n) | (val >> (8 - n))) & 0xff

def ror8(val, n):
    n = n & 7
    return ((val >> n) | (val << (8 - n))) & 0xff

def nibble_swap(val):
    return ((val << 4) | (val >> 4)) & 0xff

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

print(f"Found {len(funcs)} functions")

def get_offset(text):
    """Extract the offset this function operates on"""
    # Pattern: add $offset,%rax followed by movzbl (%rax)
    m = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl', text)
    if m:
        return int(m.group(1), 16)

    # Pattern: no add before movzbl (%rax) -> offset 0
    if re.search(r'mov\s+-0x[0-9a-f]+\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
        return 0

    # Pattern: lea offset(%rdx),%rbx (used with rol8/ror8)
    m = re.search(r'lea\s+0x([0-9a-f]+)\([^)]+\),%rbx', text)
    if m:
        return int(m.group(1), 16)

    # Try first add to %rax
    m = re.search(r'add\s+\$0x([0-9a-f]+),%rax', text)
    if m:
        return int(m.group(1), 16)

    return None

def get_operation(text):
    """Extract operation from function body"""

    # Nibble swap: shl $0x4 followed by shr $0x4
    if 'shl    $0x4,%eax' in text and 'shr    $0x4' in text:
        return ('nibble_swap', 0)

    # rol8/ror8 calls
    if 'rol8' in text:
        m = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if m:
            return ('rol8', int(m.group(1), 16))

    if 'ror8' in text:
        m = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if m:
            return ('ror8', int(m.group(1), 16))

    # NOT
    if re.search(r'\tnot\s+%[er]?[abcd][xl]', text):
        return ('not', 0)

    # NEG
    if re.search(r'\tneg\s+%[er]?[abcd][xl]', text):
        return ('neg', 0)

    # XOR (on any register)
    m = re.search(r'\txor\s+\$(0x[0-9a-f]+),%[er]?[abcd][xl]', text)
    if m:
        return ('xor', int(m.group(1), 16))

    # IMUL: mov $const,%ecx/edx; imul
    m = re.search(r'mov\s+\$(0x[0-9a-f]+),%e[cd]x\n[^\n]*imul', text)
    if m:
        return ('mul', int(m.group(1), 16) & 0xff)

    # rsub: mov $const,%edx; sub %ecx,%edx
    if 'sub    %ecx,%edx' in text:
        m = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx', text)
        if m:
            return ('rsub', int(m.group(1), 16))

    # LEA with negative offset (SUB): lea -0xNN(%rax),%edx
    m = re.search(r'lea\s+-0x([0-9a-f]+)\([^)]+\),%edx', text)
    if m:
        return ('sub', int(m.group(1), 16))

    # LEA with positive offset (ADD): lea 0xNN(%rax),%edx then mov %dl
    if 'mov    %dl,(' in text:
        m = re.search(r'lea\s+0x([0-9a-f]+)\([^)]+\),%edx', text)
        if m:
            return ('add', int(m.group(1), 16))

    # Direct SUB: sub $const,%edx
    m = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if m:
        return ('sub', int(m.group(1), 16))

    # Direct ADD: add $const,%edx
    m = re.search(r'\tadd\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if m:
        return ('add', int(m.group(1), 16))

    # Complex multiplication via shifts
    shifts = re.findall(r'shl\s+\$0x([0-9a-f]+),%eax', text)
    if shifts:
        # Compute multiplication factor
        adds_edx = len(re.findall(r'add\s+%edx,%eax', text))
        subs_edx = len(re.findall(r'sub\s+%edx,%eax', text))
        adds_ecx = len(re.findall(r'add\s+%ecx,%eax', text))
        subs_ecx = len(re.findall(r'sub\s+%ecx,%eax', text))

        # Compute the factor
        factor = 1
        total_adds = adds_edx + adds_ecx
        total_subs = subs_edx + subs_ecx

        for i, s in enumerate(shifts):
            shift_val = int(s, 16)
            factor = factor << shift_val
            # After each shift, check if add or sub
            if i < len(shifts) - 1 or total_adds > 0:
                # There's another op after this shift
                if total_adds > total_subs:
                    factor += 1
                elif total_subs > total_adds:
                    factor -= 1

        # If there are adds/subs remaining after last shift
        remaining_adds = total_adds - len(shifts) + 1
        remaining_subs = total_subs - len(shifts) + 1
        if remaining_adds > 0:
            factor += 1
        elif remaining_subs > 0:
            factor -= 1

        return ('mul', factor & 0xff)

    return None

def apply_op(val, op, operand):
    if op == 'nibble_swap':
        return nibble_swap(val)
    elif op == 'rol8':
        return rol8(val, operand)
    elif op == 'ror8':
        return ror8(val, operand)
    elif op == 'not':
        return (~val) & 0xff
    elif op == 'neg':
        return (-val) & 0xff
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
transforms = defaultdict(list)  # offset -> list of (func_num, op, operand)
errors = 0

for i in range(5000):
    fname = f'f_{i}'
    if fname not in funcs:
        continue
    text = funcs[fname]
    if 'memcmp' in text:
        continue

    offset = get_offset(text)
    if offset is None or offset >= 42:
        continue

    op_data = get_operation(text)
    if op_data is None:
        errors += 1
        continue

    transforms[offset].append((i, op_data[0], op_data[1]))

total_transforms = sum(len(v) for v in transforms.values())
print(f"Parsed {total_transforms} transformations, {errors} errors")

# Sort each offset's transforms by function number
for offset in transforms:
    transforms[offset].sort(key=lambda x: x[0])

# Debug: show first 5 transforms for offset 0
print("\nFirst 10 transforms for offset 0:")
for func_num, op, operand in transforms[0][:10]:
    print(f"  f_{func_num}: {op} {operand}")

# Brute force each position
flag = ['?'] * 42

for offset in range(42):
    if offset not in transforms:
        c = expected[offset]
        flag[offset] = chr(c) if 32 <= c < 127 else f'[{c:02x}]'
        continue

    ops = transforms[offset]
    expected_val = expected[offset]

    found = False
    for input_val in range(256):
        val = input_val
        for _, op, operand in ops:
            val = apply_op(val, op, operand)

        if val == expected_val:
            flag[offset] = chr(input_val) if 32 <= input_val < 127 else f'[{input_val:02x}]'
            found = True
            break

    if not found:
        print(f"No solution for offset {offset}")

print("\n=== RESULT ===")
flag_str = ''.join(flag)
print("Flag:", flag_str)

if flag_str.startswith('uoftctf{'):
    print("\n*** Flag starts correctly! ***")
