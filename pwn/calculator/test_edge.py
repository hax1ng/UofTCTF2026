#!/usr/bin/env python3
"""
Test edge cases and unusual inputs
"""
from pwn import *

context.log_level = 'info'
context.arch = 'amd64'

def conn():
    if args.REMOTE:
        return remote('34.162.229.67', 5000)
    else:
        return process('./calc/chall')

def send_expr(p, expr):
    p.recvuntil(b'Enter expression (or quit): ')
    p.sendline(expr.encode() if isinstance(expr, str) else expr)
    line = p.recvline()
    if b'Result = ' in line:
        result = line.split(b'Result = ')[1].strip()
        try:
            return int(result.decode())
        except:
            return result.decode()
    elif b'Error' in line:
        return f"ERROR: {line}"
    return line

def main():
    p = conn()

    log.info("=== Edge case testing ===")

    # Test negative numbers
    log.info("\n[1] Negative numbers")
    r = send_expr(p, "-5")
    log.info(f"'-5' -> {r}")

    r = send_expr(p, "0-10")
    log.info(f"'0-10' -> {r}")

    # Test division
    log.info("\n[2] Division")
    r = send_expr(p, "10/3")
    log.info(f"'10/3' -> {r}")

    r = send_expr(p, "10/0")
    log.info(f"'10/0' -> {r}")

    # Test large numbers
    log.info("\n[3] Large numbers")
    r = send_expr(p, "999999999999999999999999999999")
    log.info(f"Very large -> {r}")

    r = send_expr(p, "2*2*2*2*2*2*2*2*2*2*2*2*2*2*2*2")
    log.info(f"2^16 chain -> {r}")

    # Test modulo
    log.info("\n[4] Modulo")
    r = send_expr(p, "17%5")
    log.info(f"'17%5' -> {r}")

    # Test overflow
    log.info("\n[5] Int128 overflow attempt")
    big = "170141183460469231731687303715884105727"  # 2^127 - 1
    r = send_expr(p, big)
    log.info(f"Max int128 -> {r}")

    r = send_expr(p, f"{big}+1")
    log.info(f"Max+1 -> {r}")

    # Test standard heap leak
    log.info("\n[6] Confirm heap leak")
    r = send_expr(p, "reset")
    send_expr(p, "3")
    r = send_expr(p, "1+2+3")
    log.info(f"'1+2+3' (should UAF) -> {r}")

    if r != 6:
        log.success("UAF confirmed!")

    p.close()

if __name__ == '__main__':
    main()
