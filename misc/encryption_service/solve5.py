#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket
import sys
import re

# My target key
my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

# A marker to identify successful decryption
marker = "XYZMARKER123"

def try_attack(num_padding_lines, lines_per_key):
    """Try attack with specific parameters"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("34.86.4.154", 5000))
    s.settimeout(30)

    data = b""
    while b"EOF" not in data:
        data += s.recv(1024)

    lines = []
    lines.append("")  # Separate from real key

    # Send padding with our key interspersed
    for i in range(num_padding_lines):
        if i > 0 and i % lines_per_key == 0:
            # Insert our key and marker
            lines.append(my_key_hex)
            lines.append(marker)

        # Use short non-hex padding
        lines.append("x")

    # Put one more key right at the end
    lines.append(my_key_hex)
    lines.append("ENDMARKER")

    lines.append("EOF")

    payload = "\n".join(lines) + "\n"
    s.sendall(payload.encode())

    data = b""
    while True:
        try:
            chunk = s.recv(8192)
            if not chunk:
                break
            data += chunk
        except:
            break
    s.close()

    output = data.decode()

    # Extract ciphertext
    ct_hex = None
    for line in output.split("\n"):
        line = line.strip()
        if line and len(line) > 60 and all(c in '0123456789abcdef' for c in line):
            ct_hex = line
            break

    if not ct_hex:
        return None, len(output)

    ct_bytes = bytes.fromhex(ct_hex)

    # Try decrypting
    results = []
    for offset in range(0, len(ct_bytes) - 32, 16):
        iv = ct_bytes[offset:offset+16]

        for ct_len in range(16, min(256, len(ct_bytes) - offset - 16) + 1, 16):
            ct = ct_bytes[offset+16:offset+16+ct_len]

            try:
                cipher = AES.new(my_key, AES.MODE_CBC, iv)
                pt = unpad(cipher.decrypt(ct), AES.block_size)

                pt_str = pt.decode(errors='replace')
                if marker in pt_str or "ENDMARKER" in pt_str or "uoftctf" in pt_str.lower():
                    results.append((offset, pt_str))
            except:
                pass

    return results, len(ct_hex)

# Try different parameters
print("[*] Testing with different padding sizes...")

for padding_size in [100, 500, 1000, 2000, 3000, 4000, 5000]:
    results, out_len = try_attack(padding_size, 100)

    if results:
        print(f"\n[+] Success with {padding_size} lines! Output len: {out_len}")
        for offset, pt in results:
            print(f"  Offset {offset}: {pt[:100]}")
            if "uoftctf" in pt.lower() or "ctf{" in pt.lower():
                print(f"\n[+] FLAG FOUND: {pt}")
    else:
        print(f"[-] No match with {padding_size} lines (output: {out_len})")
