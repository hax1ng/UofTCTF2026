#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket
import sys

# Target key that we'll try to decrypt with
my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

# Marker that we'll look for in decrypted output
# This will be placed right after our key in the input
marker = "FLAGMARKER12345"

print("[*] Connecting...")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("34.86.4.154", 5000))
s.settimeout(30)

data = b""
while b"EOF" not in data:
    data += s.recv(1024)
print("[*] Connected")

lines = []
lines.append("")  # Separate from real key

# Send MANY copies of our key followed by a marker
# At least one should land at a batch boundary
# The marker helps us identify successful decryption

for i in range(5000):
    # Each iteration: key, then marker, then some padding
    lines.append(my_key_hex)  # Our key
    lines.append(marker)       # Our marker
    lines.append("abc")        # Some filler

lines.append("EOF")

payload = "\n".join(lines) + "\n"
s.sendall(payload.encode())
print(f"[*] Sent {len(lines)} lines")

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

# Try decrypting with our key, looking for our marker or the flag
print("[*] Scanning for marker and flag...")

for offset in range(0, len(ct_bytes) - 32, 16):
    iv = ct_bytes[offset:offset+16]

    for ct_len in range(16, min(512, len(ct_bytes) - offset - 16) + 1, 16):
        ct = ct_bytes[offset+16:offset+16+ct_len]

        try:
            cipher = AES.new(my_key, AES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size)

            # Look for our marker
            if marker.encode() in pt or b"uoftctf" in pt.lower():
                print(f"\n[+] FOUND at offset {offset}:")
                print(pt.decode(errors='replace'))
                print()

        except:
            pass

print("[*] Done scanning")
