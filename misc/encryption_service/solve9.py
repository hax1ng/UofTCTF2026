#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket

my_key_hex = "00000000000000000000000000000000"
my_key = bytes.fromhex(my_key_hex)

# The file structure is:
# Line 0: real key (from server)
# Line 1+: our input lines
# Last: flag
#
# If xargs batch size is B, then:
# - Batch 0 args: file lines 0 to B-1 (argv[1]=real key)
# - Batch 1 args: file lines B to 2B-1 (argv[1]=file line B = our line B-1)
#
# We need to test different batch sizes and put our key at the right position

# Test batch sizes around the estimated 240
for test_batch_size in range(230, 270, 5):
    print(f"\n[*] Trying batch size {test_batch_size}...")

    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("34.86.4.154", 5000))
    s.settimeout(30)

    data = b""
    while b"EOF" not in data:
        data += s.recv(1024)

    lines = []

    # Our lines start at file line 1
    # For batch boundary at B, we need our key at file line B, which is our line index B-1
    # (since line 0 is the real key)

    total_lines = 1000  # Enough for several batches

    for i in range(total_lines):
        # i is our 0-indexed line number
        # This will be file line i+1 (since file line 0 is real key)
        file_line = i + 1

        # Place our key at batch boundaries
        if file_line % test_batch_size == 0:
            lines.append(my_key_hex)
            lines.append("MARK_" + str(file_line))
        else:
            lines.append("Z" * 30)  # Invalid hex padding

    lines.append("EOF")

    s.sendall(("\n".join(lines) + "\n").encode())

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
        print(f"  No ciphertext")
        continue

    ct_bytes = bytes.fromhex(ct_hex)

    # Try decrypting
    for offset in range(0, len(ct_bytes) - 32, 16):
        iv = ct_bytes[offset:offset+16]
        for ct_len in range(16, min(256, len(ct_bytes) - offset - 16) + 1, 16):
            ct = ct_bytes[offset+16:offset+16+ct_len]
            try:
                cipher = AES.new(my_key, AES.MODE_CBC, iv)
                pt = unpad(cipher.decrypt(ct), AES.block_size)
                pt_str = pt.decode(errors='replace')
                if "MARK_" in pt_str:
                    print(f"  [+] FOUND MARKER: {pt_str[:50]}...")
                if "uoftctf" in pt_str.lower():
                    print(f"  [+] FLAG: {pt_str}")
            except:
                pass

print("\n[*] Done testing")
