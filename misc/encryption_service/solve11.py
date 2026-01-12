#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket
import time

my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

print("[*] Connecting...")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("34.86.4.154", 5000))
s.settimeout(120)

data = b""
while b"EOF" not in data:
    data += s.recv(1024)
print("[*] Connected")

# The jail has 5MB tmp limit, so we can send up to ~5MB
# Use longer lines and more of them
# Each line is a valid 32-hex key

lines = []
padding_key = "11111111111111111111111111111111"

# Put our key at various intervals to maximize chance of hitting boundary
# Try 100K+ lines of short content for high arg count

total_lines = 100000
key_interval = 1000  # Every 1000 lines

for i in range(total_lines):
    if i > 0 and i % key_interval == 0:
        lines.append(my_key_hex)  # Our known key
        lines.append("M" + str(i))  # Short marker
    else:
        lines.append("a")  # Single char - valid hex, minimal size

lines.append("EOF")

payload = "\n".join(lines) + "\n"
print(f"[*] Sending {len(lines)} lines, ~{len(payload)/1024:.0f}KB")

# Send in chunks to avoid buffer issues
chunk_size = 65536
for i in range(0, len(payload), chunk_size):
    s.sendall(payload[i:i+chunk_size].encode())
    time.sleep(0.01)

print("[*] Sent, waiting for response...")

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

output = data.decode(errors='replace')
print(f"[*] Received {len(output)} bytes")

# Check for errors
if "error" in output.lower() or "exception" in output.lower():
    print("[!] Possible error in output")
    print(output[-500:])

# Extract ciphertext
ct_hex = None
for line in output.split("\n"):
    line = line.strip()
    if line and len(line) > 100 and all(c in '0123456789abcdef' for c in line):
        ct_hex = line
        break

if not ct_hex:
    print("[-] No ciphertext found")
    print("Last 500 chars:", output[-500:])
    exit(1)

print(f"[*] Ciphertext: {len(ct_hex)} hex chars = {len(ct_hex)//2} bytes")
ct_bytes = bytes.fromhex(ct_hex)

# The ciphertext might be from multiple batches
# Look for our markers
print("[*] Scanning...")

for offset in range(0, len(ct_bytes) - 32, 16):
    iv = ct_bytes[offset:offset+16]

    for ct_len in range(16, min(256, len(ct_bytes) - offset - 16) + 1, 16):
        ct = ct_bytes[offset+16:offset+16+ct_len]

        try:
            cipher = AES.new(my_key, AES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size)
            pt_str = pt.decode(errors='replace')

            if pt_str.startswith("M") and pt_str[1:].isdigit():
                print(f"[+] Marker at offset {offset}: {pt_str}")

            if "uoftctf" in pt_str.lower():
                print(f"\n[+] FLAG: {pt_str}")
        except:
            pass

print("[*] Done")
