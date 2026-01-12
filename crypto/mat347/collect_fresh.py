#!/usr/bin/env python3
"""
Collect fresh data from the server with a different strategy.
Try: Do exchange FIRST, then sign.
"""

from pwn import *
from hashlib import sha256
from Crypto.Util.number import bytes_to_long, long_to_bytes
import string
import itertools
import re

HOST = "104.196.21.25"
PORT = 5000

def h(m):
    return bytes_to_long(sha256(m.encode()).digest())

def solve_pow(r):
    """Solve the proof of work."""
    # Read until we get the actual challenge
    data = r.recvuntil(b"starts with '").decode()
    # Find the prefix and target
    match = re.search(r"sha256\('([^']+)' \+ \?\?\?\) starts with '", data)
    if not match:
        print(f"[-] Failed to find prefix in: {data[:100]}...")
        return None
    prefix = match.group(1)

    # Read the target
    target_data = r.recvuntil(b"'").decode()
    target = target_data.rstrip("'")
    r.recvline()  # rest of line

    print(f"[*] Solving PoW: prefix='{prefix}', target='{target}'")

    charset = string.ascii_letters + string.digits
    for combo in itertools.product(charset, repeat=3):
        suffix = ''.join(combo)
        test = prefix + suffix
        hash_val = sha256(test.encode()).hexdigest()
        if hash_val.startswith(target):
            print(f"[+] Found: {suffix}")
            return suffix
    return None

def main():
    context.log_level = 'error'
    print("[*] Connecting...")
    r = remote(HOST, PORT)

    # Solve PoW
    solution = solve_pow(r)
    if not solution:
        print("[-] PoW failed")
        r.close()
        return

    r.sendline(solution.encode())

    # Wait for response
    resp = r.recvline().decode().strip()
    print(f"[*] Response: {resp}")

    if "Wrong" in resp:
        print("[-] Wrong PoW")
        r.close()
        return

    # Get pubkey
    if "Correct" in resp:
        r.recvline()  # Possible extra line

    pubkey_line = r.recvline().decode().strip()
    if not pubkey_line.startswith("("):
        pubkey_line = r.recvline().decode().strip()

    match = re.match(r'\((\d+),\s*(\d+)\)', pubkey_line)
    if not match:
        print(f"[-] Failed to parse pubkey: {pubkey_line}")
        r.close()
        return
    Qx = int(match.group(1))
    Qy = int(match.group(2))
    print(f"[+] Q = ({Qx}, {Qy})")

    print("\n[*] === Strategy: Exchange first, then signs ===")

    # First exchange
    print("[*] Exchange...")
    r.recvuntil(b"Sign or Exchange? ")
    r.sendline(b"exchange")
    ct1_hex = r.recvline().decode().strip()
    print(f"[+] CT: {ct1_hex[:32]}...")

    # Sign with same message many times
    signatures = []
    print("[*] Collecting 50 signatures with message 'a'...")
    for i in range(50):
        r.recvuntil(b"Sign or Exchange? ")
        r.sendline(b"sign")
        r.recvuntil(b"Message: ")
        r.sendline(b"a")
        sig_line = r.recvline().decode().strip()
        parts = sig_line.split()
        ri = int(parts[0])
        si = int(parts[1])
        signatures.append((ri, si))
        if i < 3:
            print(f"  Sig {i}: r={ri}, s={si}")

    r.close()

    # Curve params
    n = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    p = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
    Gx = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
    Gy = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5

    z = h("a")
    c = 1 + h("a")

    # Save data
    print("\n[*] Saving to data_fresh.py...")
    with open("data_fresh.py", "w") as f:
        f.write(f"# Fresh data - exchange done FIRST\n")
        f.write(f"# Exchange: k_ex = h(str(cnt_0)), counter -> cnt_0 + 1\n")
        f.write(f"# Sign i: k_i = h(str(cnt_0 + 1 + i*c))\n")
        f.write(f"# To decrypt: need k_ex = h(str(cnt_0))\n")
        f.write(f"# If sigs work at cnt: exchange was at cnt - 1\n")
        f.write(f"#\n")
        f.write(f"Qx = {Qx}\n")
        f.write(f"Qy = {Qy}\n")
        f.write(f"z = {z}\n")
        f.write(f"c = {c}\n")
        f.write(f"n = {n}\n")
        f.write(f"p = {p}\n")
        f.write(f"Gx = {Gx}\n")
        f.write(f"Gy = {Gy}\n")
        f.write(f"ct_hex = '{ct1_hex}'\n")
        f.write(f"num_sigs = {len(signatures)}\n")
        f.write(f"signatures = [\n")
        for ri, si in signatures:
            f.write(f"    ({ri}, {si}),\n")
        f.write(f"]\n")

    print(f"[+] Saved {len(signatures)} signatures")

if __name__ == "__main__":
    main()
