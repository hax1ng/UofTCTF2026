#!/usr/bin/env python3
from pwn import *

context.log_level = 'debug'
context.arch = 'amd64'

# Run with GDB to observe the UAF
p = gdb.debug('./calc/chall', '''
# Break at getMemo call for right operand
b *0x402d7c
# Break after getting right reference
b *0x402d93
# Break at getMemo call for left operand
b *0x402d9d
# Break before eval call
b *0x402dc5

# Also break at push_back to see reallocations
# b *_ZNSt6vectorI6Int128SaIS0_EE9push_backEOS0_

continue
''')

p.recvuntil(b'Enter expression (or quit): ')
p.sendline(b"2")  # First, add "2" to memo at index 0
p.recvuntil(b'Enter expression (or quit): ')

# Now input "1+2" which should trigger the UAF
p.sendline(b"1+2")
p.interactive()
