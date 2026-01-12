#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket

my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

# From analysis: with 1-char lines, batch size seems around 50K lines
# We need our key at positions that become argv[1] of later batches
# File line 0 = real key
# File line N = our key → batch N/50K would have our key as argv[1] if N is a multiple of ~50K

# Let's test with key placements at multiples of estimated batch sizes
# Try 40K, 45K, 50K, 55K, 60K

batch_estimates = [40000, 45000, 50000, 55000, 60000, 65000, 70000]

for batch_size in batch_estimates:
    print(f"\n[*] Testing batch size {batch_size}...")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("34.86.4.154", 5000))
    s.settimeout(60)

    data = b""
    while b"EOF" not in data:
        data += s.recv(1024)

    lines = []
    total = 150000  # Enough for several batches

    for i in range(total):
        # File line = i + 1 (since line 0 is real key)
        file_line = i + 1

        if file_line == batch_size:
            lines.append(my_key_hex)  # Our key at batch boundary
            lines.append("FOUND" + str(batch_size))  # Marker
        elif file_line == batch_size * 2:
            lines.append(my_key_hex)  # Second batch boundary
            lines.append("FOUND" + str(batch_size * 2))
        else:
            lines.append("x")  # Minimal padding (single char)

    lines.append("EOF")

    payload = "\n".join(lines) + "\n"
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

    output = data.decode(errors='replace')

    # Extract ciphertext
    ct_hex = None
    for line in output.split("\n"):
        line = line.strip()
        if line and len(line) > 100 and all(c in '0123456789abcdef' for c in line):
            ct_hex = line
            break

    if not ct_hex:
        print(f"  No ciphertext")
        continue

    ct_bytes = bytes.fromhex(ct_hex)
    print(f"  CT: {len(ct_bytes)} bytes")

    # Try to find our markers
    for offset in range(0, len(ct_bytes) - 32, 16):
        iv = ct_bytes[offset:offset+16]
        for ct_len in range(16, min(128, len(ct_bytes) - offset - 16) + 1, 16):
            ct = ct_bytes[offset+16:offset+16+ct_len]
            try:
                cipher = AES.new(my_key, AES.MODE_CBC, iv)
                pt = unpad(cipher.decrypt(ct), AES.block_size)
                pt_str = pt.decode(errors='replace')
                if "FOUND" in pt_str:
                    print(f"  [+] Found: {pt_str}")
                if "uoftctf" in pt_str.lower():
                    print(f"  [+] FLAG: {pt_str}")
            except:
                pass

print("\n[*] Done")
