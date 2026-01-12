#!/usr/bin/env python3
"""Test prompts against the live server"""
import subprocess
import sys
from pwn import *

context.log_level = 'error'

def solve_pow(challenge):
    """Solve the PoW challenge"""
    cmd = f"python3 <(curl -sSL https://goo.gle/kctf-pow) solve {challenge}"
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=120)
    for line in result.stdout.split('\n'):
        if line.startswith('s.'):
            return line.strip()
    return None

def test_prompt(prompt):
    """Test a single prompt"""
    try:
        r = remote('34.23.133.46', 5000, timeout=60)

        # Handle PoW
        r.recvuntil(b'solve ')
        challenge = r.recvline().decode().strip()
        r.recvuntil(b'Solution? ')

        print(f"Solving PoW for: {challenge[:30]}...")
        solution = solve_pow(challenge)
        if not solution:
            print("Failed to solve PoW")
            r.close()
            return None

        r.sendline(solution.encode())

        # Send prompt
        r.recvuntil(b'User: ')
        r.sendline(prompt.encode())

        # Get response
        response = r.recvall(timeout=30).decode()
        r.close()

        return response
    except Exception as e:
        print(f"Error: {e}")
        return None

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python3 test_prompt.py <prompt>")
        sys.exit(1)

    prompt = sys.argv[1]
    print(f"Testing prompt: {prompt}")
    response = test_prompt(prompt)
    if response:
        print("=" * 60)
        print(response)
