#!/usr/bin/env python3
import subprocess
import sys
import os

os.chdir('/home/kali/Downloads/UofTCTF2026/rev/will_u_accept_some_magic')

def test_password(pw):
    """Test a password and return True if correct"""
    try:
        result = subprocess.run(
            ['node', 'test.mjs'],
            input=pw + '\n',
            capture_output=True,
            text=True,
            timeout=2
        )
        output = result.stdout
    except subprocess.TimeoutExpired as e:
        output = e.stdout.decode() if e.stdout else ""

    # Check if we got CORRECT before any INCORRECT
    lines = output.split('\n')
    for line in lines:
        if 'CORRECT!' in line:
            return True, output
        if 'INCORRECT' in line:
            return False, output
    return False, output

if __name__ == '__main__':
    if len(sys.argv) > 1:
        pw = sys.argv[1]
    else:
        pw = input("Password to test: ")

    correct, output = test_password(pw)
    print(f"Password: {pw}")
    print(f"Result: {'CORRECT' if correct else 'INCORRECT'}")
    print(f"Output:\n{output[:500]}")
