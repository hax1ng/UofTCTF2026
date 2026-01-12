#!/usr/bin/env python3
"""Use GDB to trace realloc"""
from pwn import *

# Disable ASLR for easier debugging
context.aslr = False
context.log_level = 'error'

p = gdb.debug('./calc/chall', '''
set disable-randomization on
# Break on realloc and print args/return
catch syscall brk
commands
silent
printf "brk: %p\\n", $rdi
continue
end
continue
''', env={'LD_PRELOAD': ''})

# Add target
p.sendlineafter(b'Enter expression (or quit): ', b'99')
p.recvline()

# Grow to near cap=128 boundary
for i in range(100, 226):
    p.sendlineafter(b'Enter expression (or quit): ', str(i).encode())
    p.recvline()

print("At size=126, triggering...")
p.sendlineafter(b'Enter expression (or quit): ', b'500+99')
result = p.recvline()
print(f"Result: {result}")

p.close()
