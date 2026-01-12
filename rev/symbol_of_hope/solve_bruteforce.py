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

# Function to apply a transformation given the assembly
def parse_and_apply_transform(text, val):
    """Parse assembly and return transformed value"""

    # Nibble swap
    if 'shl    $0x4,%eax' in text and 'shr    $0x4' in text:
        return nibble_swap(val)

    # ror8
    if 'call' in text and 'ror8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            return ror8(val, int(rot_match.group(1), 16))

    # rol8
    if 'call' in text and 'rol8' in text:
        rot_match = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if rot_match:
            return rol8(val, int(rot_match.group(1), 16))

    # NOT
    if re.search(r'\tnot\s+%[er]?d[xl]', text):
        return (~val) & 0xff

    # NEG
    if re.search(r'\tneg\s+%[er]?d[xl]', text):
        return (-val) & 0xff

    # IMUL
    if '\timul' in text:
        mul_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%ecx', text)
        if mul_match:
            mul = int(mul_match.group(1), 16) & 0xff
            return (val * mul) & 0xff

    # rsub: mov $const,%edx; sub %ecx,%edx -> const - val
    if re.search(r'mov\s+\$0x[0-9a-f]+,%edx\n[^\n]*sub\s+%ecx,%edx', text):
        const_match = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx', text)
        if const_match:
            const = int(const_match.group(1), 16)
            return (const - val) & 0xff

    # Multiply patterns via shifts
    # Pattern: shl $0x6; add %ecx -> val * 65
    if re.search(r'shl\s+\$0x6,%eax\n[^\n]*add\s+%ecx,%eax', text):
        return (val * 65) & 0xff

    # Pattern: shl $0x6; sub %ecx -> val * 63
    if re.search(r'shl\s+\$0x6,%eax\n[^\n]*sub\s+%ecx,%eax', text):
        return (val * 63) & 0xff

    # Pattern: ((val*8+val)*8+val) = val * 73
    if re.search(r'shl\s+\$0x3,%eax\n[^\n]*add\s+%edx,%eax\n[^\n]*shl\s+\$0x3,%eax\n[^\n]*add\s+%edx,%eax', text):
        return (val * 73) & 0xff

    # SUB via lea
    lea_sub = re.search(r'lea\s+-0x([0-9a-f]+)\(%rax\),%edx', text)
    if lea_sub:
        return (val - int(lea_sub.group(1), 16)) & 0xff

    # ADD via lea (at end)
    lea_add = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%edx\n[^\n]*mov[^\n]*\n[^\n]*mov\s+%dl,\(%rax\)', text)
    if lea_add:
        return (val + int(lea_add.group(1), 16)) & 0xff

    # Direct SUB
    sub_match = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if sub_match:
        return (val - int(sub_match.group(1), 16)) & 0xff

    # Direct ADD
    add_match = re.search(r'\tadd\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if add_match:
        return (val + int(add_match.group(1), 16)) & 0xff

    # XOR
    xor_match = re.search(r'\txor\s+\$(0x[0-9a-f]+),%[er]?d[xl]', text)
    if xor_match:
        return val ^ (int(xor_match.group(1), 16) & 0xff)

    return None

# Parse each function to extract offset and store function text
func_data = []  # List of (func_num, offset, text)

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

    # Pattern 2: offset 0
    if offset is None:
        if re.search(r'mov\s+-0x8\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
            offset = 0

    # Pattern 3: lea with %rbx
    if offset is None:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rdx\),%rbx', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)

    # Pattern 4: lea with %rcx
    if offset is None:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%rcx', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)

    # Pattern 5: lea with %rdx
    if offset is None:
        lea_match = re.search(r'lea\s+0x([0-9a-f]+)\(%rax\),%rdx', text)
        if lea_match:
            offset = int(lea_match.group(1), 16)

    if offset is None:
        first_add = re.search(r'add\s+\$0x([0-9a-f]+),%rax', text)
        if first_add:
            offset = int(first_add.group(1), 16)

    if offset is None or offset >= 42:
        continue

    func_data.append((i, offset, text))

print(f"Parsed {len(func_data)} valid transformations")

# Group by offset
offset_funcs = defaultdict(list)
for func_num, offset, text in sorted(func_data, key=lambda x: x[0]):
    offset_funcs[offset].append((func_num, text))

# For each offset, brute force: try all 256 input values, apply all transforms, find which gives expected
flag = ['?'] * 42

for offset in range(42):
    if offset not in offset_funcs:
        c = expected[offset]
        flag[offset] = chr(c) if 32 <= c < 127 else f'[{c:02x}]'
        continue

    transforms = offset_funcs[offset]
    expected_val = expected[offset]

    found = False
    for input_val in range(256):
        val = input_val
        ok = True
        for func_num, text in transforms:
            result = parse_and_apply_transform(text, val)
            if result is None:
                ok = False
                break
            val = result

        if ok and val == expected_val:
            flag[offset] = chr(input_val) if 32 <= input_val < 127 else f'[{input_val:02x}]'
            found = True
            break

    if not found:
        print(f"No solution found for offset {offset}")

print("\n=== RESULT ===")
print("Flag:", ''.join(flag))
print("\nExpected: uoftctf{...}")
