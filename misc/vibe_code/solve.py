#!/usr/bin/env python3
import subprocess
import re
from pwn import *

context.log_level = 'info'

def solve_challenge(prompt):
    r = remote('34.23.133.46', 5000)

    # Receive PoW challenge
    data = r.recvuntil(b'Solution?').decode()
    print(data)

    # Extract the solver command
    match = re.search(r'python3.*solve\s+(\S+)', data)
    if match:
        pow_challenge = match.group(1)
        print(f"PoW challenge: {pow_challenge}")

        # Solve PoW using curl and python
        cmd = f"curl -sSL https://goo.gle/kctf-pow | python3 - solve {pow_challenge}"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        solution = result.stdout.strip()
        print(f"Solution: {solution}")

        r.sendline(solution.encode())

    # Now send our prompt
    r.recvuntil(b'User: ')
    r.sendline(prompt.encode())

    # Get response
    response = r.recvall(timeout=120).decode()
    print(response)
    r.close()
    return response

if __name__ == "__main__":
    import sys
    prompt = sys.argv[1] if len(sys.argv) > 1 else "Write a hello world program in C"
    solve_challenge(prompt)
