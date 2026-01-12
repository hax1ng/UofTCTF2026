#!/usr/bin/env python3
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
import socket

def solve():
    # My controlled key (32 hex chars = 16 bytes)
    my_key_hex = "00000000000000000000000000000000"
    my_key = bytes.fromhex(my_key_hex)

    # Connect to service
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("34.86.4.154", 5000))
    s.settimeout(10)

    # Receive welcome
    data = b""
    while b"EOF" not in data:
        data += s.recv(1024)
    print("[*] Received welcome")

    # Send lots of padding to overflow xargs buffer
    # Then inject our known key at a split point
    lines_to_send = []

    # Send padding (many lines of "AAAA..." to fill buffer)
    for i in range(5000):
        lines_to_send.append("A" * 16)  # 16 chars per line

    # Insert our controlled key (must be valid 32-char hex)
    lines_to_send.append(my_key_hex)

    # Send more padding to push flag into this invocation
    for i in range(100):
        lines_to_send.append("B" * 16)

    # End input
    lines_to_send.append("EOF")

    payload = "\n".join(lines_to_send) + "\n"
    s.sendall(payload.encode())
    print(f"[*] Sent {len(lines_to_send)} lines")

    # Receive all output
    data = b""
    while True:
        try:
            chunk = s.recv(4096)
            if not chunk:
                break
            data += chunk
        except:
            break
    s.close()

    output = data.decode()
    print(f"[*] Received {len(output)} bytes of output")

    # Extract the hex ciphertext after "Here is the encryption."
    lines = output.split("\n")
    for line in lines:
        if line and all(c in '0123456789abcdef' for c in line):
            ct_hex = line
            break
    else:
        print("[-] Could not find ciphertext line")
        print(output[-1000:])
        return

    print(f"[*] Ciphertext length: {len(ct_hex)} hex chars = {len(ct_hex)//2} bytes")

    # The output contains multiple IV+CT pairs concatenated
    # Each pair: 32 hex (IV) + N*32 hex (CT blocks)
    # We need to try decrypting chunks with our known key

    ct_bytes = bytes.fromhex(ct_hex)

    # Try different offsets - the split point varies
    # The output might be multiple encryptions concatenated
    block_size = 16

    print("[*] Trying to find and decrypt with our key...")

    # Scan through, trying IV at each block boundary
    for offset in range(0, len(ct_bytes) - 32, 16):
        iv = ct_bytes[offset:offset+16]

        # Try different ciphertext lengths
        for ct_len in range(32, min(256, len(ct_bytes) - offset - 16) + 1, 16):
            ct = ct_bytes[offset+16:offset+16+ct_len]

            try:
                cipher = AES.new(my_key, AES.MODE_CBC, iv)
                pt = unpad(cipher.decrypt(ct), AES.block_size)

                # Check if plaintext looks valid
                if b"uoftctf{" in pt or b"uotctf{" in pt:
                    print(f"[+] Found flag at offset {offset}!")
                    print(f"[+] Plaintext: {pt}")
                    return

                # Check for mostly printable ASCII
                if pt and all(32 <= b < 127 or b in (10, 13) for b in pt):
                    if len(pt) > 10:
                        print(f"[?] Possible plaintext at offset {offset}: {pt[:100]}")
            except:
                pass

    print("[-] Flag not found with brute force, trying systematic approach...")

    # The output might have multiple encryption outputs
    # Each starts with a new IV (random 16 bytes)
    # Look for patterns suggesting encryption boundaries

if __name__ == "__main__":
    solve()
