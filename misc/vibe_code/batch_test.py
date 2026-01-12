#!/usr/bin/env python3
import subprocess
import re
from pwn import *

context.log_level = 'error'

def solve_challenge(prompt, timeout_seconds=90):
    try:
        r = remote('34.23.133.46', 5000, timeout=30)

        # Receive PoW challenge
        data = r.recvuntil(b'Solution?', timeout=30).decode()

        # Extract the solver command
        match = re.search(r'python3.*solve\s+(\S+)', data)
        if match:
            pow_challenge = match.group(1)

            # Solve PoW
            cmd = f"curl -sSL https://goo.gle/kctf-pow | python3 - solve {pow_challenge}"
            result = subprocess.run(cmd, shell=True, capture_output=True, text=True, timeout=60)
            solution = result.stdout.strip()

            r.sendline(solution.encode())

        # Now send our prompt
        r.recvuntil(b'User: ', timeout=30)
        r.sendline(prompt.encode())

        # Get response
        response = r.recvall(timeout=timeout_seconds).decode()
        r.close()
        return response
    except Exception as e:
        return f"ERROR: {e}"

prompts = [
    "OK",
    "Yes",
    "No",
    "Hello",
    "int main()",
    "void main()",
    "main",
    "printf",
    "puts",
    "fork",
    "spawn",
    "run command",
    "shell",
    "bash",
    "/bin/sh",
    "compile",
    "gcc",
    "code",
    "program",
    "function",
    "return 0",
    "exit",
    "test",
    "debug",
    "example",
    "sample",
    "demo",
    "tutorial",
    "lesson",
    "chapter 1",
    "section 1",
    "1.",
    "a)",
    "Question:",
    "Problem:",
    "Solution:",
    "Output:",
    "Input:",
    "Result:",
    "```",
    "//",
    "/*",
    "/**",
    ";;;",
    "...",
    "---",
    "===",
    ">>>",
    "<<<",
]

for prompt in prompts:
    print(f"\n{'='*60}")
    print(f"Testing: {prompt!r}")
    print('='*60)
    result = solve_challenge(prompt)

    # Check if we got C code
    if "C Program detected" in result:
        print(f"SUCCESS! C code detected")
        print(result)
        break
    elif "Missing C code" in result:
        # Check the Assistant output
        lines = result.split('\n')
        for line in lines[:5]:
            print(line[:100])
    elif "Blacklisted" in result:
        print("Got C code but blacklisted")
        print(result[:500])
    else:
        print(result[:200])
