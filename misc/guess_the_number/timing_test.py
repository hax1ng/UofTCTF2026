#!/usr/bin/env python3
from pwn import *
import time

def make_comparison(op, arg1, arg2):
    return {'op': op, 'arg1': arg1, 'arg2': arg2}

def connect():
    return remote('35.231.13.90', 5000)

def send_expr_timed(io, expr):
    io.recvuntil(b'): ')
    start = time.time()
    io.sendline(repr(expr).encode())
    response = io.recvline()
    elapsed = time.time() - start
    return response.decode().strip(), elapsed

def main():
    io = connect()

    # Test 1: Simple comparison (baseline)
    expr1 = make_comparison('>', 'x', 0)
    result1, time1 = send_expr_timed(io, expr1)
    print(f"Simple comparison: {result1}, time: {time1:.4f}s")

    # Test 2: More complex - x % 2
    expr2 = make_comparison('%', 'x', 2)
    result2, time2 = send_expr_timed(io, expr2)
    print(f"x % 2: {result2}, time: {time2:.4f}s")

    # Test 3: Exponentiation - 2 ** 1000000 (independent of x)
    expr3 = make_comparison('**', 2, 1000000)
    result3, time3 = send_expr_timed(io, expr3)
    print(f"2 ** 1000000: {result3}, time: {time3:.4f}s")

    # Test 4: Larger exponentiation
    expr4 = make_comparison('**', 2, 5000000)
    result4, time4 = send_expr_timed(io, expr4)
    print(f"2 ** 5000000: {result4}, time: {time4:.4f}s")

    # Test 5: Very large exponentiation
    expr5 = make_comparison('**', 2, 10000000)
    result5, time5 = send_expr_timed(io, expr5)
    print(f"2 ** 10000000: {result5}, time: {time5:.4f}s")

    # Test 6: Exponentiation depending on x
    # 2 ** (x % 100000)  - this varies based on x
    expr6 = make_comparison('**', 2, make_comparison('%', 'x', 100000))
    result6, time6 = send_expr_timed(io, expr6)
    print(f"2 ** (x % 100000): {result6}, time: {time6:.4f}s")

    # Test 7: Scale up
    expr7 = make_comparison('**', 2, make_comparison('*', make_comparison('%', 'x', 100), 100000))
    result7, time7 = send_expr_timed(io, expr7)
    print(f"2 ** ((x % 100) * 100000): {result7}, time: {time7:.4f}s")

    io.close()

if __name__ == "__main__":
    main()
