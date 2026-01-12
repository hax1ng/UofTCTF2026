#!/usr/bin/env python3
import subprocess
import re
from collections import defaultdict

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

# Look at first function and analyze it carefully
print("\n=== f_0 disassembly ===")
print(funcs['f_0'])

print("\n=== f_1 disassembly ===")
print(funcs['f_1'])

print("\n=== f_2 disassembly ===")
print(funcs['f_2'])

# Let's trace a single byte through all transformations manually
# First, get offsets for functions 0, 1, 2
for fname in ['f_0', 'f_1', 'f_2', 'f_3', 'f_4', 'f_5']:
    text = funcs[fname]
    # Extract the offset
    offset_match = re.search(r'add\s+\$0x([0-9a-f]+),%rax\n[^\n]*movzbl', text)
    if offset_match:
        offset = int(offset_match.group(1), 16)
    else:
        offset = 0
        if re.search(r'movzbl\s+\(%rax\)', text):
            pass
        else:
            offset = "unknown"
    print(f"{fname}: offset={offset}")
