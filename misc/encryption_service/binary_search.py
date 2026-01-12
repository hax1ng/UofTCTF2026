#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket
import time

my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

def test_position(pos, line_len=50):
    """Put our key at position 'pos' and see if we can decrypt our marker"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("34.86.4.154", 5000))
    s.settimeout(30)

    data = b""
    while b"EOF" not in data:
        data += s.recv(1024)

    lines = []
    total = pos + 1000  # Enough lines after our key position

    for i in range(total):
        file_line = i + 1  # Accounting for real key at file line 0

        if file_line == pos:
            lines.append(my_key_hex)  # Our known key
            lines.append("KEYFOUND")   # Marker
        else:
            lines.append("X" * line_len)  # Padding (invalid hex)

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

    output = data.decode(errors='replace')

    # Extract ciphertext
    ct_hex = None
    for line in output.split("\n"):
        line = line.strip()
        if line and len(line) > 60 and all(c in '0123456789abcdef' for c in line):
            ct_hex = line
            break

    if not ct_hex:
        return False, 0, "no_ct"

    ct_bytes = bytes.fromhex(ct_hex)

    # Try to find our marker
    for offset in range(0, len(ct_bytes) - 32, 16):
        iv = ct_bytes[offset:offset+16]
        for ct_len in range(16, min(128, len(ct_bytes) - offset - 16) + 1, 16):
            ct = ct_bytes[offset+16:offset+16+ct_len]
            try:
                cipher = AES.new(my_key, AES.MODE_CBC, iv)
                pt = unpad(cipher.decrypt(ct), AES.block_size)
                if b"KEYFOUND" in pt:
                    return True, len(ct_bytes), pt.decode(errors='replace')
            except:
                pass

    return False, len(ct_bytes), "not_found"

# Binary search for batch boundary
# With 50-char lines, estimate batch size ~1000-3000
print("[*] Binary searching for batch boundary...")

low, high = 100, 5000
found_positions = []

for line_len in [30, 50, 80]:
    print(f"\n[*] Testing with {line_len}-char lines...")

    # Try several positions
    for pos in range(200, 2500, 100):
        time.sleep(0.5)  # Rate limiting
        success, ct_size, msg = test_position(pos, line_len)
        print(f"  Pos {pos}: ct_size={ct_size}, {'FOUND!' if success else 'no'}")

        if success:
            print(f"\n[+] FOUND at position {pos}!")
            print(f"    Message: {msg}")
            found_positions.append((pos, line_len, msg))

if found_positions:
    print("\n[*] Found positions:")
    for pos, ll, msg in found_positions:
        print(f"  Line length {ll}, position {pos}: {msg}")
else:
    print("\n[-] No positions found")
