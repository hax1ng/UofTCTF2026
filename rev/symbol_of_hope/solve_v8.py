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

def analyze_shift_pattern(text):
    """Analyze shift-based multiplication pattern and return (multiplier, add_offset)"""
    # Check for common patterns:
    # val*3 = val*2 + val (add %eax,%eax; add %edx,%eax or add %eax,%edx)
    # val*19 = val*8*2 + val + (val*8+val) = complex

    # Look for lea after the shifts for add offset
    m_lea_add = re.search(r'lea\s+0x([0-9a-f]+)\(%[re]ax\),%edx', text)
    m_lea_sub = re.search(r'lea\s+-0x([0-9a-f]+)\(%[re]ax\),%edx', text)

    add_offset = 0
    if m_lea_add:
        add_offset = int(m_lea_add.group(1), 16)
    elif m_lea_sub:
        add_offset = -int(m_lea_sub.group(1), 16)

    # Also check for direct sub/add to %edx (when result is in edx)
    if add_offset == 0:
        m_sub_edx = re.search(r'sub\s+\$0x([0-9a-f]+),%edx', text)
        m_add_edx = re.search(r'add\s+\$0x([0-9a-f]+),%edx', text)
        if m_sub_edx:
            add_offset = -int(m_sub_edx.group(1), 16)
        elif m_add_edx:
            add_offset = int(m_add_edx.group(1), 16)

    # Also check for direct add to %eax (when result is in eax, after neg)
    if add_offset == 0:
        m_add_eax = re.search(r'add\s+\$0x([0-9a-f]+),%eax', text)
        m_sub_eax = re.search(r'sub\s+\$0x([0-9a-f]+),%eax', text)
        if m_add_eax:
            add_offset = int(m_add_eax.group(1), 16)
        elif m_sub_eax:
            add_offset = -int(m_sub_eax.group(1), 16)

    # Pattern for val*19 + offset: shl $0x3, add, add %eax,%eax, add, lea
    # val*8 + val = val*9, val*9*2 = val*18, val*18 + val = val*19
    if 'shl    $0x3,%eax' in text and 'add    %eax,%eax' in text:
        # Count add %edx,%eax or add %ecx,%eax after the shl
        if text.count('add    %edx,%eax') >= 2 or (text.count('add    %edx,%eax') == 1 and 'add    %eax,%eax' in text):
            return (19, add_offset)

    # Pattern for val*27 + offset: val*3*8 + val*3 = val*27
    # Variant A: uses %ecx
    if 'add    %eax,%eax' in text and 'lea    0x0(,%rax,8),%ecx' in text:
        return (27, add_offset)
    # Variant B: uses %edx
    if 'add    %eax,%eax' in text and 'lea    0x0(,%rax,8),%edx' in text:
        return (27, add_offset)

    # Pattern for val*(-7) + offset: lea 0x0(,%rax,8),%ecx; sub %ecx,%eax
    # val - val*8 = val*(1-8) = val*(-7)
    if 'lea    0x0(,%rax,8),%ecx' in text and 'sub    %ecx,%eax' in text and 'add    %eax,%eax' not in text:
        return ((-7) & 0xff, add_offset)

    # Pattern for val*25 + offset: shl $0x2 + add = val*5, then
    # lea 0x0(,%rax,4) + add = val*5*4 + val*5 = val*25
    # Variant A: uses %edx
    if 'shl    $0x2,%eax' in text and 'add    %edx,%eax' in text and 'lea    0x0(,%rax,4),%edx' in text and 'add    %eax,%edx' in text:
        return (25, add_offset)
    # Variant B: uses %ecx
    if 'shl    $0x2,%eax' in text and 'add    %ecx,%eax' in text and 'lea    0x0(,%rax,4),%ecx' in text:
        if text.count('add    %ecx,%eax') == 2:
            return (25, add_offset)

    # Pattern for val*(-5) + offset: val*5 then neg
    # shl $0x2; add %ecx = *5, neg = *(-5)
    if 'shl    $0x2,%eax' in text and 'add    %ecx,%eax' in text and 'neg    %eax' in text:
        return ((-5) & 0xff, add_offset)
    # Variant B: uses %edx
    if 'shl    $0x2,%eax' in text and 'add    %edx,%eax' in text and 'neg    %eax' in text:
        return ((-5) & 0xff, add_offset)

    # Pattern for val*(-9) + offset: val*9 then neg
    # shl $0x3; add %ecx = *9, neg = *(-9)
    if 'shl    $0x3,%eax' in text and 'add    %ecx,%eax' in text and 'neg    %eax' in text:
        return ((-9) & 0xff, add_offset)
    # Variant B: uses %edx
    if 'shl    $0x3,%eax' in text and 'add    %edx,%eax' in text and 'neg    %eax' in text:
        return ((-9) & 0xff, add_offset)

    # Pattern for val*81 + offset: val*9 * 8 + val*9 = val*81
    # Variant A: shl $0x3; add %ecx = *9, lea 0x0(,%rax,8),%ecx; add %ecx = *9*(8+1) = *81
    if 'shl    $0x3,%eax' in text and 'lea    0x0(,%rax,8),%ecx' in text:
        if text.count('add    %ecx,%eax') == 2:
            return (81, add_offset)
    # Variant B: shl $0x3; add %edx = *9, lea 0x0(,%rax,8),%edx; add %eax,%edx = *9*(8+1) = *81
    if 'shl    $0x3,%eax' in text and 'add    %edx,%eax' in text and 'lea    0x0(,%rax,8),%edx' in text and 'add    %eax,%edx' in text:
        return (81, add_offset)

    # Pattern for val*11 + offset: shl $0x2 = *4, add = *5, add %eax,%eax = *10, add = *11
    # Key: shl must come BEFORE add %eax,%eax (to distinguish from mul*13)
    # Variant A: shl $0x2; add %edx = *5, add %eax,%eax = *10, add %eax,%edx = *11
    if 'shl    $0x2,%eax' in text and 'add    %edx,%eax' in text and 'add    %eax,%eax' in text and 'add    %eax,%edx' in text:
        shl_pos = text.find('shl    $0x2,%eax')
        add_eax_pos = text.find('add    %eax,%eax')
        if shl_pos < add_eax_pos:  # shl comes before add %eax,%eax
            return (11, add_offset)
    # Variant B: shl $0x2; add %ecx = *5, add %eax,%eax = *10, add %eax,%ecx = *11
    if 'shl    $0x2,%eax' in text and 'add    %ecx,%eax' in text and 'add    %eax,%eax' in text and 'add    %eax,%ecx' in text:
        shl_pos = text.find('shl    $0x2,%eax')
        add_eax_pos = text.find('add    %eax,%eax')
        if shl_pos < add_eax_pos:  # shl comes before add %eax,%eax
            return (11, add_offset)

    # Pattern for val*13 + offset: val*3 * 4 + val
    # Variant A: add %eax,%eax; add %edx,%eax = *3, shl $0x2 = *12, add %edx,%eax = *13
    # Variant B: add %eax,%eax; add %edx,%eax = *3, shl $0x2 = *12, add %eax,%edx = *13
    if 'add    %eax,%eax' in text and 'shl    $0x2,%eax' in text:
        if text.count('add    %edx,%eax') == 2:
            return (13, add_offset)
        if 'add    %edx,%eax' in text and 'add    %eax,%edx' in text:
            return (13, add_offset)

    # Pattern for val*3 + offset (two variants: result in eax or edx)
    # Variant A: add %eax,%eax; add %ecx,%eax -> result in eax
    # Variant B: add %eax,%eax; add %eax,%edx -> result in edx
    if 'add    %eax,%eax' in text and 'shl' not in text and 'lea    0x0' not in text:
        if 'add    %ecx,%eax' in text or 'add    %eax,%edx' in text:
            return (3, add_offset)

    # Single shift patterns
    shifts = re.findall(r'shl\s+[$]0x([0-9a-f]+),%eax', text)
    if shifts:
        shift_vals = [int(s, 16) for s in shifts]
        if len(shift_vals) == 1:
            base = 1 << shift_vals[0]
            # add %edx,%eax or add %ecx,%eax: result in eax = val*base + val = val*(base+1)
            if 'add    %ecx,%eax' in text or 'add    %edx,%eax' in text:
                return (base + 1, add_offset)
            # add %eax,%edx or add %eax,%ecx: result in edx/ecx = val + val*base = val*(base+1)
            elif 'add    %eax,%edx' in text or 'add    %eax,%ecx' in text:
                return (base + 1, add_offset)
            # Check if original value is restored before sub (pattern: shl; mov %eax,%ecx; mov %esi,%eax; sub %ecx,%eax)
            # This gives val - val*base = (1-base)*val
            elif ('sub    %ecx,%eax' in text or 'sub    %edx,%eax' in text):
                # Check if original value is restored to %eax before the sub (mov %esi,%eax)
                if 'mov    %esi,%eax' in text:
                    return ((1 - base) & 0xff, add_offset)
                else:
                    return (base - 1, add_offset)
            elif 'sub    %eax,%edx' in text or 'sub    %eax,%ecx' in text:
                return ((1 - base) & 0xff, add_offset)
        elif len(shift_vals) == 2:
            s1, s2 = shift_vals
            factor = ((1 << s1) + 1) * (1 << s2) + 1
            return (factor, add_offset)

    return None

def get_operation(text):
    """Return a SINGLE operation tuple (op, operand1, operand2)"""

    # Nibble swap (but not if there's also shl for multiplication)
    if 'shl    $0x4,%eax' in text and 'shr    $0x4' in text and 'add    %' not in text:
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

    # NOT (but not if there's shl for multiplication)
    if re.search(r'\tnot\s+%[er]?[abcd][xl]', text) and 'shl' not in text:
        return ('not', 0, 0)

    # NEG (but not if there's shl for multiplication - will be handled as mul with negative)
    if re.search(r'\tneg\s+%[er]?[abcd][xl]', text) and 'shl' not in text:
        return ('neg', 0, 0)

    # XOR
    m = re.search(r'\txor\s+[$](0x[0-9a-f]+),%[er]?[abcd][xl]', text)
    if m:
        return ('xor', int(m.group(1), 16), 0)

    # (val+1)*const pattern - via imul
    if 'lea    0x1(%rax),%ecx' in text and 'imul' in text:
        m = re.search(r'mov\s+[$](0x[0-9a-f]+),%esi', text)
        if m:
            mul_val = int(m.group(1), 16) & 0xff
            if 'mov    %eax,%edx' in text:
                after = text.split('mov    %eax,%edx')[-1]
                m_sub = re.search(r'sub\s+[$]0x([0-9a-f]+),%[er]?d', after)
                m_add = re.search(r'add\s+[$]0x([0-9a-f]+),%[er]?d', after)
                if m_sub:
                    return ('add1mulsub', mul_val, int(m_sub.group(1), 16))
                elif m_add:
                    return ('add1muladd', mul_val, int(m_add.group(1), 16))
            return ('add1mul', mul_val, 0)

    # (val+1)*const pattern - via shift+sub (pattern from f_619: (val+1)*(1-16))
    # lea 0x1(%rax),%edx; shl $0x4,%ecx; sub %ecx,%esi = (val+1) * (1 - 16) = (val+1) * (-15)
    if 'lea    0x1(%rax),%edx' in text and 'shl    $0x4,%ecx' in text and 'sub    %ecx,%esi' in text:
        return ('add1mul', (-15) & 0xff, 0)

    # IMUL patterns
    m = re.search(r'mov\s+[$](0x[0-9a-f]+),%e[cd]x\n[^\n]*imul', text)
    if m:
        mul_val = int(m.group(1), 16) & 0xff
        # Check for lea directly after imul
        m_lea_add = re.search(r'imul[^\n]*\n[^\n]*lea\s+0x([0-9a-f]+)\(%[re]ax\),%edx', text)
        m_lea_sub = re.search(r'imul[^\n]*\n[^\n]*lea\s+-0x([0-9a-f]+)\(%[re]ax\),%edx', text)
        if m_lea_add:
            return ('muladd', mul_val, int(m_lea_add.group(1), 16))
        elif m_lea_sub:
            return ('mulsub', mul_val, int(m_lea_sub.group(1), 16))
        # Check for mov %eax,%edx pattern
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

    # Shift-based multiplication patterns (with or without lea offset)
    shift_result = analyze_shift_pattern(text)
    if shift_result:
        mul_factor, add_offset = shift_result
        if add_offset > 0:
            return ('muladd', mul_factor & 0xff, add_offset)
        elif add_offset < 0:
            return ('mulsub', mul_factor & 0xff, -add_offset)
        else:
            return ('mul', mul_factor & 0xff, 0)

    # Simple LEA SUB (no shift-based mul)
    if 'shl' not in text and 'imul' not in text:
        m = re.search(r'lea\s+-0x([0-9a-f]+)\([^)]+\),%edx', text)
        if m:
            return ('sub', int(m.group(1), 16), 0)

    # Simple LEA ADD (no shift-based mul)
    if 'mov    %dl,(' in text and 'shl' not in text and 'imul' not in text:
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

# Trace position for debugging
import sys
if '--trace' in sys.argv:
    try:
        idx = sys.argv.index('--trace')
        pos = int(sys.argv[idx + 1])
    except:
        pos = 1

    # Find input that produces expected output
    exp_val = expected[pos]
    ops = transforms.get(pos, [])

    print(f"\n=== Tracing position {pos} (expected output: 0x{exp_val:02x}) ===")
    print(f"Functions for this position: {len(ops)}")

    # Try to find valid input
    for test_inp in range(256):
        val = test_inp
        for _, op, op1, op2 in ops:
            val = apply_op(val, op, op1, op2)
        if val == exp_val:
            print(f"Input 0x{test_inp:02x} ({chr(test_inp) if 32 <= test_inp < 127 else '?'}) produces 0x{exp_val:02x}")
            break
    else:
        print(f"No input produces 0x{exp_val:02x}")
        print("Last 10 ops:")
        val = 0x66  # try 'f'
        for func_num, op, op1, op2 in ops[-15:]:
            print(f'  f_{func_num}: 0x{val:02x} -> ({op}, {op1}, {op2})')
            val = apply_op(val, op, op1, op2)
        print(f'  Final: 0x{val:02x}')
