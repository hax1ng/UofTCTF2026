#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket

my_key_hex = "00000000000000000000000000000000"  # All zeros - our target key
my_key = bytes.fromhex(my_key_hex)

# ALL lines will be valid 32-hex keys so ALL batches succeed
# We'll use our zero-key at specific positions
# Then search output for content that decrypts with our key

print("[*] Connecting...")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("34.86.4.154", 5000))
s.settimeout(60)

data = b""
while b"EOF" not in data:
    data += s.recv(1024)
print("[*] Connected")

lines = []

# Build a pattern where our key appears at many positions
# Use different valid hex keys for padding
padding_key = "11111111111111111111111111111111"  # All 1s for padding

total_lines = 5000

# Put our zero-key every N lines to hit potential batch boundaries
key_interval = 50  # Place our key frequently

for i in range(total_lines):
    if i % key_interval == 0:
        lines.append(my_key_hex)  # Our zero key
        lines.append("MARKER" + str(i).zfill(5))  # Marker after key
    else:
        lines.append(padding_key)  # Valid hex padding

lines.append("EOF")

payload = "\n".join(lines) + "\n"
print(f"[*] Sending {len(lines)} lines")
s.sendall(payload.encode())

data = b""
while True:
    try:
        chunk = s.recv(16384)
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
    if line and len(line) > 100 and all(c in '0123456789abcdef' for c in line):
        ct_hex = line
        break

if not ct_hex:
    print("[-] No ciphertext found")
    print(output[-500:])
    exit(1)

print(f"[*] Ciphertext: {len(ct_hex)} hex chars = {len(ct_hex)//2} bytes")
ct_bytes = bytes.fromhex(ct_hex)

# Scan for our markers or flag
print("[*] Scanning for decryptable content with our key...")

found = []
for offset in range(0, len(ct_bytes) - 32, 16):
    iv = ct_bytes[offset:offset+16]

    for ct_len in range(16, min(512, len(ct_bytes) - offset - 16) + 1, 16):
        ct = ct_bytes[offset+16:offset+16+ct_len]

        try:
            cipher = AES.new(my_key, AES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size)
            pt_str = pt.decode(errors='replace')

            if "MARKER" in pt_str:
                print(f"[+] Marker at offset {offset}: {pt_str[:60]}")
                found.append((offset, pt_str))

            if "uoftctf" in pt_str.lower() or "flag" in pt_str.lower():
                print(f"\n[+] FLAG at offset {offset}:")
                print(pt_str)
        except:
            pass

print(f"\n[*] Found {len(found)} markers")
if not found:
    print("[-] No content decrypted with our key")
