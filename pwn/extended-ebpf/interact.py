#!/usr/bin/env python3
import subprocess
import socket
import sys
import time
import re

HOST = "34.26.243.6"
PORT = 5000

def solve_pow(challenge):
    """Solve the proof of work challenge"""
    result = subprocess.run(
        ["sh", "-c", f"curl -sSfL https://pwn.red/pow | sh -s {challenge}"],
        capture_output=True, text=True, timeout=60
    )
    return result.stdout.strip()

def main():
    print(f"[*] Connecting to {HOST}:{PORT}")
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect((HOST, PORT))
    s.settimeout(30)

    # Receive PoW prompt
    data = b""
    while b"solution:" not in data:
        chunk = s.recv(4096)
        if not chunk:
            break
        data += chunk
        print(data.decode(errors='ignore'), end='', flush=True)

    # Extract challenge
    match = re.search(r'sh -s (\S+)', data.decode())
    if match:
        challenge = match.group(1)
        print(f"\n[*] Solving PoW for challenge: {challenge}")
        solution = solve_pow(challenge)
        print(f"[*] Solution: {solution[:50]}...")

        # Send solution
        s.send(solution.encode() + b"\n")

    # Now interact with the VM
    print("[*] Waiting for login prompt...")
    time.sleep(2)

    # Receive more data
    s.settimeout(120)
    data = b""
    try:
        while True:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
            print(chunk.decode(errors='ignore'), end='', flush=True)
            if b"login:" in data or b"~ #" in data or b"~ $" in data:
                break
    except socket.timeout:
        pass

    # Login as ctf
    print("\n[*] Logging in as ctf...")
    s.send(b"ctf\n")
    time.sleep(2)

    # Get shell
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    # Run commands
    print("\n[*] Running commands...")
    s.send(b"id\n")
    time.sleep(1)
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    s.send(b"ls -la /root/ 2>&1 || echo 'cannot list root'\n")
    time.sleep(1)
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    s.send(b"cat /etc/passwd\n")
    time.sleep(1)
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    s.send(b"uname -a\n")
    time.sleep(1)
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    s.send(b"cat /proc/version\n")
    time.sleep(1)
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    # Check BPF availability
    s.send(b"ls -la /sys/kernel/debug/\n")
    time.sleep(1)
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    s.send(b"cat /proc/sys/kernel/unprivileged_bpf_disabled\n")
    time.sleep(1)
    data = s.recv(4096)
    print(data.decode(errors='ignore'), end='', flush=True)

    s.close()

if __name__ == "__main__":
    main()
