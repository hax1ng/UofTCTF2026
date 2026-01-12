#!/usr/bin/env python3
from pwn import *
import subprocess
import re

context.log_level = 'debug'

r = remote('136.107.76.27', 5000)

# Receive POW challenge
data = r.recvuntil(b'solution:')
print(f"Received: {data}")

# Extract the challenge
match = re.search(rb's\.[\w+=]+\.[\w+=]+', data)
if match:
    challenge = match.group(0).decode()
    print(f"Challenge: {challenge}")

    # Solve POW
    result = subprocess.run(
        f'curl -sSfL https://pwn.red/pow | sh -s {challenge}',
        shell=True, capture_output=True, text=True
    )
    solution = result.stdout.strip()
    print(f"Solution: {solution}")

    r.sendline(solution.encode())

    # Now interact
    r.interactive()
else:
    print("Could not find challenge")
    r.interactive()
