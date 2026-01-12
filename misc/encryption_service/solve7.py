#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket
import sys

my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

# From testing: xargs splits approximately every 1296-1297 args with 100-char lines
# We want to put our key at EXACT batch boundaries

print("[*] Connecting...")
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.connect(("34.86.4.154", 5000))
s.settimeout(120)

data = b""
while b"EOF" not in data:
    data += s.recv(1024)
print("[*] Connected")

# Strategy: Put our fake key at positions that might be batch starts
# Batch sizes vary, so we'll put keys at multiple candidate positions

lines = []
lines.append("")  # Empty first line (separates from real key)

# Approximate batch size based on testing: ~1296 args per batch
batch_size = 1296

# Send enough data for multiple batches, placing our key at each batch start
total_batches = 10  # Enough to ensure flag is in one of our keyed batches
total_args = batch_size * total_batches

for i in range(total_args):
    # At batch boundary positions, insert our key
    if i > 0 and i % batch_size == 0:
        lines.append(my_key_hex)  # Our controlled key (32 chars)
        lines.append("MARKER" + str(i))  # Marker to identify batch
    else:
        # Use 100-char padding (similar to test)
        lines.append("P" * 100)

lines.append("EOF")

payload = "\n".join(lines) + "\n"
print(f"[*] Sending {len(lines)} lines (~{len(payload)/1024:.0f}KB)")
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
    print("Output:", output[-500:])
    sys.exit(1)

print(f"[*] Ciphertext: {len(ct_hex)} hex chars = {len(ct_hex)//2} bytes")
ct_bytes = bytes.fromhex(ct_hex)

# The ciphertext is multiple IV+CT pairs concatenated
# Try decrypting at each 16-byte boundary looking for our markers or flag
print("[*] Scanning for decryptable content...")

found_markers = []
for offset in range(0, len(ct_bytes) - 32, 16):
    iv = ct_bytes[offset:offset+16]

    for ct_len in range(16, min(1024, len(ct_bytes) - offset - 16) + 1, 16):
        ct = ct_bytes[offset+16:offset+16+ct_len]

        try:
            cipher = AES.new(my_key, AES.MODE_CBC, iv)
            pt = unpad(cipher.decrypt(ct), AES.block_size)
            pt_str = pt.decode(errors='replace')

            if "MARKER" in pt_str:
                print(f"[+] Found marker at offset {offset}: {pt_str[:80]}...")
                found_markers.append((offset, pt_str))

            if "uoftctf" in pt_str.lower() or "flag" in pt_str.lower():
                print(f"\n[+] FLAG FOUND at offset {offset}:")
                print(pt_str)
                print()
        except:
            pass

print(f"[*] Found {len(found_markers)} markers")
print("[*] Done")
