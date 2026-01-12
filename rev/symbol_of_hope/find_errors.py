#!/usr/bin/env python3
import subprocess
import re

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

def get_offset(text):
    m = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl', text)
    if m:
        return int(m.group(1), 16)
    if re.search(r'mov\s+-0x[0-9a-f]+\(%rbp\),%rax\n[^\n]*movzbl\s+\(%rax\)', text):
        return 0
    m = re.search(r'lea\s+0x([0-9a-f]+)\([^)]+\),%rbx', text)
    if m:
        return int(m.group(1), 16)
    m = re.search(r'add\s+\$0x([0-9a-f]+),%rax', text)
    if m:
        return int(m.group(1), 16)
    return None

def get_operation(text):
    if 'shl    $0x4,%eax' in text and 'shr    $0x4' in text:
        return ('nibble_swap', 0)
    if 'rol8' in text:
        m = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if m:
            return ('rol8', int(m.group(1), 16))
    if 'ror8' in text:
        m = re.search(r'mov\s+\$0x([0-9a-f]+),%esi', text)
        if m:
            return ('ror8', int(m.group(1), 16))
    if re.search(r'\tnot\s+%[er]?[abcd][xl]', text):
        return ('not', 0)
    if re.search(r'\tneg\s+%[er]?[abcd][xl]', text):
        return ('neg', 0)
    m = re.search(r'\txor\s+\$(0x[0-9a-f]+),%[er]?[abcd][xl]', text)
    if m:
        return ('xor', int(m.group(1), 16))
    m = re.search(r'mov\s+\$(0x[0-9a-f]+),%e[cd]x\n[^\n]*imul', text)
    if m:
        return ('mul', int(m.group(1), 16) & 0xff)
    if 'sub    %ecx,%edx' in text:
        m = re.search(r'mov\s+\$(0x[0-9a-f]+),%edx', text)
        if m:
            return ('rsub', int(m.group(1), 16))
    m = re.search(r'lea\s+-0x([0-9a-f]+)\([^)]+\),%edx', text)
    if m:
        return ('sub', int(m.group(1), 16))
    if 'mov    %dl,(' in text:
        m = re.search(r'lea\s+0x([0-9a-f]+)\([^)]+\),%edx', text)
        if m:
            return ('add', int(m.group(1), 16))
    m = re.search(r'\tsub\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if m:
        return ('sub', int(m.group(1), 16))
    m = re.search(r'\tadd\s+\$0x([0-9a-f]+),%[er]?d[xl]', text)
    if m:
        return ('add', int(m.group(1), 16))
    shifts = re.findall(r'shl\s+\$0x([0-9a-f]+),%eax', text)
    if shifts:
        return ('mul_shift', shifts)  # Placeholder
    return None

# Find error functions
errors = []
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
        errors.append((fname, offset, text))

print(f"Found {len(errors)} error functions")
for fname, offset, text in errors:
    print(f"\n=== {fname} (offset {offset}) ===")
    print(text[:800])
