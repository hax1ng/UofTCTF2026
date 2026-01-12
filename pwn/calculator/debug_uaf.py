#!/usr/bin/env python3
"""
Debug UAF behavior to understand exact trigger conditions
"""
from pwn import *

context.log_level = 'error'
context.arch = 'amd64'

def conn():
    return process('./calc/chall')

def send_expr(p, expr, timeout=3):
    try:
        p.recvuntil(b'Enter expression (or quit): ', timeout=timeout)
        p.sendline(expr.encode() if isinstance(expr, str) else expr)
        line = p.recvline(timeout=timeout)
        if b'Result = ' in line:
            result = line.split(b'Result = ')[1].strip()
            try:
                return int(result.decode())
            except:
                return result.decode()
        return line.decode()
    except:
        return None

def reset(p):
    try:
        p.recvuntil(b'Enter expression (or quit): ', timeout=2)
        p.sendline(b'reset')
    except:
        pass

def main():
    # Test 1: What happens with simple expressions
    print("="*60)
    print("Test 1: Simple addition from empty")
    print("="*60)

    p = conn()
    r = send_expr(p, "5+3")
    print(f"5+3 = {r} (expected 8)")
    p.close()

    # Test 2: Add entry first, then simple addition
    print("\nTest 2: Add entry, then 5+3")
    p = conn()
    send_expr(p, "100")
    r = send_expr(p, "5+3")
    print(f"After adding 100: 5+3 = {r}")
    p.close()

    # Test 3: Working pattern
    print("\nTest 3: Working pattern 1+2+target")
    p = conn()
    send_expr(p, "77777")
    r = send_expr(p, "1+2+77777")
    print(f"1+2+77777 = {r} (expected 77780)")
    p.close()

    # Test 4: Check RIGHT already in map
    print("\nTest 4: 5+3 where 3 already exists")
    p = conn()
    send_expr(p, "3")
    r = send_expr(p, "5+3")
    print(f"5+3 = {r} (expected 8)")
    p.close()

    # Test 5: 1+2+3 where 3 already exists
    print("\nTest 5: 1+2+3 where 3 already exists")
    p = conn()
    send_expr(p, "3")
    r = send_expr(p, "1+2+3")
    print(f"1+2+3 = {r} (expected 6)")
    p.close()

    # Test 6: Multiple entries, then compound
    print("\nTest 6: Multiple entries then compound")
    p = conn()
    send_expr(p, "77777")
    send_expr(p, "88888")
    r = send_expr(p, "1+2+77777")
    print(f"1+2+77777 = {r} (expected 77780)")
    p.close()

    # Test 7: Target in LEFT position
    print("\nTest 7: 77777+1+2 (target on left)")
    p = conn()
    send_expr(p, "77777")
    r = send_expr(p, "77777+1+2")
    print(f"77777+1+2 = {r} (expected 77780)")
    p.close()

    # Test 8: Nested expression
    print("\nTest 8: (1+2)+3 style parsing")
    p = conn()
    send_expr(p, "3")
    r = send_expr(p, "1+2+3")  # Parses as 1 + (2+3) or (1+2) + 3?
    print(f"1+2+3 after adding 3 = {r}")
    p.close()

    # Test 9: Explicit order test
    print("\nTest 9: Testing A+B+C parsing")
    p = conn()
    # A+B+C: left operator is first '+' at index 1
    # So left="A", right="B+C"
    # evalAtom(A+B+C) -> getMemo(B+C), getMemo(A)
    send_expr(p, "111")  # This is our "C"
    r = send_expr(p, "999+888+111")  # left="999", right="888+111"
    print(f"999+888+111 = {r} (expected 1998)")
    p.close()

    # Test 10: Size progression
    print("\nTest 10: Size/capacity progression")
    p = conn()
    for i in range(8):
        r = send_expr(p, str(10000 + i))
        print(f"Entry {i}: added {10000+i} = {r}")
    r = send_expr(p, "1+2+10000")
    print(f"After 8 entries, 1+2+10000 = {r}")
    p.close()

if __name__ == '__main__':
    main()
