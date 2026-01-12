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
    m = re.search(r'add\s+[$]0x([0-9a-f]+),%rax\n[^\n]*movzbl', text)
    if m:
        return int(m.group(1), 16)
    if re.search(r'mov\s+-0x[0-9a-f]+\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
        return 0
    m = re.search(r'lea\s+0x([0-9a-f]+)\([^)]+\),%rbx', text)
    if m:
        return int(m.group(1), 16)
    m = re.search(r'add\s+[$]0x([0-9a-f]+),%rax', text)
    if m:
        return int(m.group(1), 16)
    return None

def get_operation(text):
    """Return a SINGLE operation tuple (op, operand1, operand2)"""

    # Nibble swap
    if 'shl    $0x4,%eax' in text and 'shr    $0x4' in text:
        return ('nibble_swap', 0, 0)

    # rol8/ror8
    if 'rol8' in text:
        m = re.search(r'mov\s+[$]0x([0-9a-f]+),%esi', text)
        if m:
            return ('rol8', int(m.group(1), 16), 0)
    if 'ror8' in text:
        m = re.search(r'mov\s+[$]0x([0-9a-f]+),%esi', text)
        if m:
            return ('ror8', int(m.group(1), 16), 0)

    # NOT
    if re.search(r'\tnot\s+%[er]?[abcd][xl]', text):
        return ('not', 0, 0)

    # NEG
    if re.search(r'\tneg\s+%[er]?[abcd][xl]', text):
        return ('neg', 0, 0)

    # XOR
    m = re.search(r'\txor\s+[$](0x[0-9a-f]+),%[er]?[abcd][xl]', text)
    if m:
        return ('xor', int(m.group(1), 16), 0)

    # (val+1)*const pattern with optional +/- after
    if 'lea    0x1(%rax),%ecx' in text and 'imul' in text:
        m = re.search(r'mov\s+[$](0x[0-9a-f]+),%esi', text)
        if m:
            mul_val = int(m.group(1), 16) & 0xff
            # Check for post-multiply sub/add via mov %eax,%edx
            if 'mov    %eax,%edx' in text:
                after = text.split('mov    %eax,%edx')[-1]
                m_sub = re.search(r'sub\s+[$]0x([0-9a-f]+),%[er]?d', after)
                m_add = re.search(r'add\s+[$]0x([0-9a-f]+),%[er]?d', after)
                if m_sub:
                    return ('add1mulsub', mul_val, int(m_sub.group(1), 16))
                elif m_add:
                    return ('add1muladd', mul_val, int(m_add.group(1), 16))
            return ('add1mul', mul_val, 0)

    # IMUL with ecx/edx - check for lea after imul for combined operations
    m = re.search(r'mov\s+[$](0x[0-9a-f]+),%e[cd]x\n[^\n]*imul', text)
    if m:
        mul_val = int(m.group(1), 16) & 0xff

        # Check for lea directly after imul (pattern: imul then lea offset(%rax),%edx)
        m_lea_add = re.search(r'imul[^\n]*\n[^\n]*lea\s+0x([0-9a-f]+)\(%[re]ax\),%edx', text)
        m_lea_sub = re.search(r'imul[^\n]*\n[^\n]*lea\s+-0x([0-9a-f]+)\(%[re]ax\),%edx', text)
        if m_lea_add:
            return ('muladd', mul_val, int(m_lea_add.group(1), 16))
        elif m_lea_sub:
            return ('mulsub', mul_val, int(m_lea_sub.group(1), 16))

        # Check for post-multiply sub/add via mov %eax,%edx pattern
        if 'mov    %eax,%edx' in text:
            after = text.split('mov    %eax,%edx')[-1]
            m_sub = re.search(r'sub\s+[$]0x([0-9a-f]+),%[er]?d', after)
            m_add = re.search(r'add\s+[$]0x([0-9a-f]+),%[er]?d', after)
            if m_sub:
                return ('mulsub', mul_val, int(m_sub.group(1), 16))
            elif m_add:
                return ('muladd', mul_val, int(m_add.group(1), 16))
        return ('mul', mul_val, 0)

    # rsub
    if 'sub    %ecx,%edx' in text:
        m = re.search(r'mov\s+[$](0x[0-9a-f]+),%edx', text)
        if m:
            return ('rsub', int(m.group(1), 16), 0)

    # mul by 27
    if 'add    %eax,%eax' in text and 'lea    0x0(,%rax,8),%ecx' in text:
        return ('mul', 27, 0)

    # mul by 3
    if 'add    %eax,%eax' in text and 'add    %ecx,%eax' in text and 'lea    0x0' not in text:
        return ('mul', 3, 0)

    # LEA SUB: lea -offset(%rax),%edx (but not after imul - handled above)
    if 'imul' not in text:
        m = re.search(r'lea\s+-0x([0-9a-f]+)\([^)]+\),%edx', text)
        if m:
            return ('sub', int(m.group(1), 16), 0)

    # LEA ADD
    if 'mov    %dl,(' in text and 'imul' not in text:
        m = re.search(r'lea\s+0x([0-9a-f]+)\([^)]+\),%edx', text)
        if m:
            return ('add', int(m.group(1), 16), 0)

    # Direct SUB
    m = re.search(r'\tsub\s+[$]0x([0-9a-f]+),%[er]?d[xl]', text)
    if m:
        return ('sub', int(m.group(1), 16), 0)

    # Direct ADD
    m = re.search(r'\tadd\s+[$]0x([0-9a-f]+),%[er]?d[xl]', text)
    if m:
        return ('add', int(m.group(1), 16), 0)

    # Shift-based multiplication
    shifts = re.findall(r'shl\s+[$]0x([0-9a-f]+),%eax', text)
    if shifts:
        shift_vals = [int(s, 16) for s in shifts]
        if len(shift_vals) == 1:
            base = 1 << shift_vals[0]
            if 'add    %ecx,%eax' in text or 'add    %edx,%eax' in text:
                return ('mul', (base + 1) & 0xff, 0)
            elif 'sub    %ecx,%eax' in text or 'sub    %edx,%eax' in text:
                return ('mul', (base - 1) & 0xff, 0)
            elif 'sub    %eax,%edx' in text:
                return ('mul', (1 - base) & 0xff, 0)
        elif len(shift_vals) == 2:
            s1, s2 = shift_vals
            factor = ((1 << s1) + 1) * (1 << s2) + 1
            return ('mul', factor & 0xff, 0)

    return None

def apply_op(val, op, op1, op2):
    if op == 'nibble_swap':
        return nibble_swap(val)
    elif op == 'rol8':
        return rol8(val, op1)
    elif op == 'ror8':
        return ror8(val, op1)
    elif op == 'not':
        return (~val) & 0xff
    elif op == 'neg':
        return (-val) & 0xff
    elif op == 'mul':
        return (val * op1) & 0xff
    elif op == 'mulsub':
        return ((val * op1) - op2) & 0xff
    elif op == 'muladd':
        return ((val * op1) + op2) & 0xff
    elif op == 'add1mul':
        return ((val + 1) * op1) & 0xff
    elif op == 'add1mulsub':
        return (((val + 1) * op1) - op2) & 0xff
    elif op == 'add1muladd':
        return (((val + 1) * op1) + op2) & 0xff
    elif op == 'rsub':
        return (op1 - val) & 0xff
    elif op == 'sub':
        return (val - op1) & 0xff
    elif op == 'add':
        return (val + op1) & 0xff
    elif op == 'xor':
        return val ^ (op1 & 0xff)
    return val

# Parse functions
transforms = defaultdict(list)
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
    transforms[offset].append((i, op_data[0], op_data[1], op_data[2]))

total = sum(len(v) for v in transforms.values())
print(f"Parsed {total} transformations, {errors} errors")

for offset in transforms:
    transforms[offset].sort(key=lambda x: x[0])

# Brute force
flag = ['?'] * 42

for offset in range(42):
    if offset not in transforms:
        c = expected[offset]
        flag[offset] = chr(c) if 32 <= c < 127 else f'[{c:02x}]'
        continue

    ops = transforms[offset]
    exp_val = expected[offset]

    found = False
    for inp in range(256):
        val = inp
        for _, op, op1, op2 in ops:
            val = apply_op(val, op, op1, op2)
        if val == exp_val:
            flag[offset] = chr(inp) if 32 <= inp < 127 else f'[{inp:02x}]'
            found = True
            break

    if not found:
        print(f"No solution for offset {offset}")

print("\n=== RESULT ===")
flag_str = ''.join(flag)
print("Flag:", flag_str)

if flag_str.startswith('uoftctf{'):
    print("\n*** Flag starts correctly! ***")
