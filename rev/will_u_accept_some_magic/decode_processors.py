#!/usr/bin/env python3
import re

# Extract initialization data from WAT file
init_data = []
with open('program_full.wat', 'r') as f:
    content = f.read()

# Pattern: i32.const 0, i32.const N, i32.const OFFSET, i32.const LENGTH, call 88, i32.const POS
pattern = r'i32\.const 0\s+i32\.const (\d+)\s+i32\.const (\d+)\s+i32\.const (\d+)\s+call 88\s+i32\.const (\d+)'
matches = re.findall(pattern, content)

print(f"Found {len(matches)} processor initializations")

# Extract data section
with open('program.wasm', 'rb') as f:
    wasm = f.read()

# Find data section start - it's at offset where UTF-16 strings are
# Let's find "Number" which should be near the start
data_start = wasm.find(b'N\x00u\x00m\x00b\x00e\x00r')
print(f"Data section starts at approx 0x{data_start:x}")

for idx, (str_idx, offset, length, position) in enumerate(matches[:40]):
    offset = int(offset)
    length = int(length)
    position = int(position)

    # The offset is from the start of data section
    # Each char in UTF-16 is 2 bytes
    actual_offset = data_start + offset
    actual_length = length * 2  # UTF-16

    if actual_offset + actual_length <= len(wasm):
        raw = wasm[actual_offset:actual_offset+actual_length]
        try:
            string = raw.decode('utf-16-le')
            print(f"Position {position}: offset={offset}, len={length}, str_idx={str_idx} -> '{string}'")
        except:
            print(f"Position {position}: offset={offset}, len={length} -> (decode error)")
    else:
        print(f"Position {position}: offset={offset}, len={length} -> (out of bounds)")
