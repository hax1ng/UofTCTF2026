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

def compute_mul_factor(text):
    """Compute multiplication factor from shift/add sequence"""
    # Look for patterns like:
    # shl $N; add %reg -> multiply by (2^N + 1)
    # shl $N; sub %reg -> multiply by (2^N - 1)

    # Count shifts and adds/subs
    shifts = re.findall(r'shl\s+\$0x([0-9a-f]+),%eax', text)
    adds = len(re.findall(r'add\s+%edx,%eax', text))
    subs = len(re.findall(r'sub\s+%edx,%eax', text))

    if not shifts:
        return None

    # Compute factor by simulating: start with 1, apply shifts and adds
    # This is an approximation - let's compute common patterns manually

    shift_vals = [int(s, 16) for s in shifts]

    # Common patterns:
    # shl 6, add: 65 (64+1)
    # shl 6, sub: 63 (64-1)
    # shl 3, add, shl 3, add: 73 ((8+1)*8+1)
    # shl 2, add, shl 3, add: 41 ((4+1)*8+1)
    # shl 2, add, shl 2, add: 21 ((4+1)*4+1)
    # shl 3, add: 9 (8+1)
    # shl 2, add: 5 (4+1)
    # etc.

    if len(shift_vals) == 1:
        factor = (1 << shift_vals[0])
        if adds == 1:
            return factor + 1
        elif subs == 1:
            return factor - 1
    elif len(shift_vals) == 2:
        # ((val << s1) +/- val) << s2) +/- val
        factor = 1 << shift_vals[0]
        if adds >= 1 or 'add' in text.split('shl')[1]:  # First operation after shift
            factor += 1
        else:
            factor -= 1
        factor = factor << shift_vals[1]
        if adds >= 2 or (adds >= 1 and 'add' in text.split('shl')[-1]):
            factor += 1
        else:
            factor -= 1
        return factor

    return None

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

    # NOT on any register
    if re.search(r'\tnot\s+%[er]?[abcd][xl]', text):
        return ('not', 0)

    # NEG on any register
    if re.search(r'\tneg\s+%[er]?[abcd][xl]', text):
        return ('neg', 0)

    # XOR on any register
    xor_match = re.search(r'\txor\s+\$(0x[0-9a-f]+),%[er]?[abcd][xl]', text)
    if xor_match:
        return ('xor', int(xor_match.group(1), 16))

    # IMUL with %ecx
    mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx\n[^\n]*imul', text)
    if mul_match:
        return ('mul', int(mul_match.group(1), 16) & 0xff)

    # IMUL with %edx
    mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx\n[^\n]*imul\s+%edx', text)
    if mul_match:
        return ('mul', int(mul_match.group(1), 16) & 0xff)

    # rsub: const - val
    if re.search(r'sub\s+%ecx,%edx', text):
        const_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx', text)
        if const_match:
            return ('rsub', int(const_match.group(1), 16))

    # Shift-based multiplication - compute factor
    if 'shl' in text and ('add' in text or 'sub' in text):
        factor = compute_mul_factor(text)
        if factor:
            return ('mul', factor & 0xff)

    # SUB via lea
    lea_sub = re.search(r'lea\s+-0x([0-9a-f]+)\(%rax\),%edx', text)
    if lea_sub:
        return ('sub', int(lea_sub.group(1), 16))

    # ADD via lea
    if 'lea' in text and 'mov    %dl,(' in text:
        lea_add = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%edx', text)
        if lea_add:
            return ('add', int(lea_add.group(1), 16))

    # Direct SUB
    sub_match = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if sub_match:
        return ('sub', int(sub_match.group(1), 16))

    # Direct ADD
    add_match = re.search(r'\tadd\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if add_match:
        return ('add', int(add_match.group(1), 16))

    return None

def apply_transform(val, op, operand):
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
error_funcs = []

for i in range(5000):
    fname = f'f_{i}'
    if fname not in funcs:
        continue

    text = funcs[fname]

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
        error_funcs.append(fname)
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
        print(f"No solution for offset {offset}")

print("\n=== RESULT ===")
flag_str = ''.join(flag)
print("Flag:", flag_str)
print("\nExpected format: uoftctf{...}")

if flag_str.startswith('uoftctf{') and flag_str.endswith('}'):
    print("\n*** FLAG FOUND! ***")
