#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket
import sys

my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

# From analysis: batch size appears to be ~240 lines (with 50-char lines)
# Try placing our key at multiples of batch size to hit boundaries

print("[*] Connecting...")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("34.86.4.154", 5000))
s.settimeout(30)

data = b""
while b"EOF" not in data:
    data += s.recv(1024)
print("[*] Connected")

# Try batch sizes around 200-250 with our key at those positions
batch_sizes = [200, 220, 240, 250, 260, 280, 300]

lines = [""]  # Separate from real key

# For each potential batch boundary, place our key
# Also put marker after each key
for pos in range(1, 2000):
    if pos in batch_sizes or (pos - 1) in batch_sizes or (pos + 1) in batch_sizes:
        lines.append(my_key_hex)  # Our 32-hex key
        lines.append("MRK" + str(pos))  # Short marker
    else:
        lines.append("X" * 50)  # Invalid hex padding (causes later batches to fail)

lines.append("EOF")

payload = "\n".join(lines) + "\n"
print(f"[*] Sending {len(lines)} lines")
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
print(f"[*] Received {len(output)} bytes")

# Extract ciphertext
ct_hex = None
for line in output.split("\n"):
    line = line.strip()
    if line and len(line) > 60 and all(c in '0123456789abcdef' for c in line):
        ct_hex = line
        break

if not ct_hex:
    print("[-] No ciphertext")
    print(output[-300:])
    sys.exit(1)

print(f"[*] CT: {len(ct_hex)//2} bytes")
ct_bytes = bytes.fromhex(ct_hex)

# Scan for markers or flag
print("[*] Scanning...")
for offset in range(0, len(ct_bytes) - 32, 16):
    iv = ct_bytes[offset:offset+16]
    for ct_len in range(16, min(512, len(ct_bytes) - offset - 16) + 1, 16):
        ct = ct_bytes[offset+16:offset+16+ct_len]
        try:
            cipher = AES.new(my_key, AES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size)
            pt_str = pt.decode(errors='replace')
            if "MRK" in pt_str or "uoftctf" in pt_str.lower():
                print(f"[+] Found at offset {offset}: {pt_str[:100]}")
        except:
            pass

print("[*] Done")
