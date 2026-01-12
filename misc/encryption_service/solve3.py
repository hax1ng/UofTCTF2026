#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket
import sys

my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

# Strategy: Place our known key at MANY positions
# At least one should land at a xargs split boundary
# The batch that uses our key will produce decryptable output

print("[*] Connecting...")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("34.86.4.154", 5000))
s.settimeout(30)

# Receive welcome
data = b""
while b"EOF" not in data:
    data += s.recv(1024)
print("[*] Connected")

lines = []
lines.append("")  # Separate from real key

# Insert our key every 50 lines
# This ensures at least one lands at a split boundary
total_lines = 8000
key_interval = 50

for i in range(total_lines):
    if i % key_interval == 0:
        # Insert our controlled key
        lines.append(my_key_hex)
    else:
        # Short padding that's clearly invalid as a key
        # Using 'G' which is NOT valid hex
        lines.append("GGGGGGGG")

lines.append("EOF")

payload = "\n".join(lines) + "\n"
s.sendall(payload.encode())
print(f"[*] Sent {len(lines)} lines (key every {key_interval} lines)")

# Receive all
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
    print("[-] No ciphertext found")
    print(output[-500:])
    sys.exit(1)

print(f"[*] Ciphertext: {len(ct_hex)} hex chars = {len(ct_hex)//2} bytes")

ct_bytes = bytes.fromhex(ct_hex)

# Try decrypting with our key at each possible offset
print("[*] Scanning for flag...")

found = False
for offset in range(0, len(ct_bytes) - 32, 16):
    iv = ct_bytes[offset:offset+16]

    for ct_len in range(16, min(512, len(ct_bytes) - offset - 16) + 1, 16):
        ct = ct_bytes[offset+16:offset+16+ct_len]

        try:
            cipher = AES.new(my_key, AES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size)

            # Check for flag patterns
            if b"uoftctf{" in pt or b"uoftctf{" in pt.lower():
                print(f"\n[+] FLAG FOUND at offset {offset}:")
                print(pt.decode(errors='replace'))
                found = True

            # Also print anything that looks like it might contain the flag
            try:
                decoded = pt.decode()
                if "ctf{" in decoded.lower() and len(decoded) < 200:
                    print(f"[?] Possible at offset {offset}: {decoded}")
                    found = True
            except:
                pass
        except:
            pass

if not found:
    print("[-] No flag found")

    # Let's also check the last portion more carefully
    print("\n[*] Checking last 1000 bytes specifically...")
    last_bytes = ct_bytes[-1000:]
    for offset in range(0, len(last_bytes) - 32, 16):
        iv = last_bytes[offset:offset+16]
        for ct_len in range(16, min(256, len(last_bytes) - offset - 16) + 1, 16):
            ct = last_bytes[offset+16:offset+16+ct_len]
            try:
                cipher = AES.new(my_key, AES.MODE_CBC, iv)
                pt = unpad(cipher.decrypt(ct), AES.block_size)
                if b"{" in pt and b"}" in pt:
                    print(f"Found braces at offset {offset}: {pt}")
            except:
                pass
