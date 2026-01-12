#!/usr/bin/env python3
from pwn import *
import time

context.log_level = 'info'

p = process(['qemu-system-x86_64',
    '-m', '128M', '-smp', '1', '-cpu', 'qemu64,+smep,+smap',
    '-kernel', 'bzImage', '-initrd', 'initramfs.cpio.gz',
    '-nographic', '-monitor', '/dev/null', '-no-reboot',
    '-append', 'console=ttyS0 quiet kaslr panic=0 oops=panic'
])

print("[*] Booting...")
p.recvuntil(b"buildroot login:", timeout=60)
p.sendline(b"ctf")
time.sleep(1)

print("[*] BPF status:")
p.sendline(b"cat /proc/sys/kernel/unprivileged_bpf_disabled")
time.sleep(0.3)
out = p.recv(timeout=1)
print(out.decode())

print("[*] Trying sysctl:")
p.sendline(b"sysctl -w kernel.unprivileged_bpf_disabled=0")
time.sleep(0.3)
out = p.recv(timeout=1)
print(out.decode())

print("[*] BPF status after:")
p.sendline(b"cat /proc/sys/kernel/unprivileged_bpf_disabled")
time.sleep(0.3)
out = p.recv(timeout=1)
print(out.decode())

print("[*] id:")
p.sendline(b"id")
time.sleep(0.3)
print(p.recv(timeout=1).decode())

p.close()
