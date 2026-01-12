#!/usr/bin/env python3
"""Test to observe realloc behavior"""
from pwn import *

context.log_level = 'debug'

p = process('./calc/chall')

# Add target
p.sendlineafter(b'Enter expression (or quit): ', b'99')
p.recvline()

# Grow to cap=128
for i in range(100, 227):
    p.sendlineafter(b'Enter expression (or quit): ', str(i).encode())
    p.recvline()

print("At size=127, cap=128")
print("Triggering with 500+99...")

p.sendlineafter(b'Enter expression (or quit): ', b'500+99')
result = p.recvline()
print(f"Result: {result}")

p.close()
