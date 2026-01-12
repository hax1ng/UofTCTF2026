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
        
        # Solve PoW
        result = subprocess.run(
            ['python3', '-c', f'''
import subprocess
result = subprocess.run(["python3", "-c", """
import subprocess
result = subprocess.check_output(["python3", "<(curl -sSL https://goo.gle/kctf-pow)", "solve", "{pow_challenge}"])
print(result.decode())
"""], capture_output=True, text=True)
print(result.stdout)
'''],
            capture_output=True, text=True, shell=False
        )
        # Actually let's use pwntools hashcash support or just shell out properly
        cmd = f"python3 <(curl -sSL https://goo.gle/kctf-pow) solve {pow_challenge}"
        result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
        solution = result.stdout.strip().split('\n')[-1]
        print(f"Solution: {solution}")
        
        r.sendline(solution.encode())
    
    # Now send our prompt
    r.recvuntil(b'User: ')
    r.sendline(prompt.encode())
    
    # Get response
    response = r.recvall(timeout=60).decode()
    print(response)
    r.close()
    return response

if __name__ == "__main__":
    import sys
    prompt = sys.argv[1] if len(sys.argv) > 1 else "Write a hello world program in C"
    solve_challenge(prompt)
