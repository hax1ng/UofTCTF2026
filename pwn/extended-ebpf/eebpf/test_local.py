#!/usr/bin/env python3
from pwn import *
import time

context.log_level = 'debug'

# Start QEMU
p = process(['qemu-system-x86_64',
    '-m', '128M',
    '-smp', '1',
    '-cpu', 'qemu64,+smep,+smap',
    '-kernel', 'bzImage',
    '-initrd', 'initramfs.cpio.gz',
    '-nographic',
    '-monitor', '/dev/null',
    '-no-reboot',
    '-append', 'console=ttyS0 quiet kaslr panic=0 oops=panic'
])

print("[*] Waiting for boot...")
p.recvuntil(b"buildroot login:", timeout=60)
p.sendline(b"ctf")
time.sleep(2)

# Check BPF status
print("[*] Checking BPF...")
p.sendline(b"cat /proc/sys/kernel/unprivileged_bpf_disabled")
time.sleep(0.5)
print(p.recv(timeout=1))

# Try enabling it
p.sendline(b"sysctl -w kernel.unprivileged_bpf_disabled=0")
time.sleep(0.5)
print(p.recv(timeout=1))

# Check again
p.sendline(b"cat /proc/sys/kernel/unprivileged_bpf_disabled")
time.sleep(0.5)
print(p.recv(timeout=1))

p.interactive()
