#!/usr/bin/env python3
import socket

def probe(num_lines, line_len):
    """Send controlled input and measure output size"""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.connect(("34.86.4.154", 5000))
    s.settimeout(30)

    # Receive welcome
    data = b""
    while b"EOF" not in data:
        data += s.recv(1024)

    # Send input
    lines = [""]  # Empty first line
    for i in range(num_lines):
        lines.append("X" * line_len)
    lines.append("EOF")

    payload = "\n".join(lines) + "\n"
    s.sendall(payload.encode())

    # Receive output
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

    # Extract ciphertext
    for line in data.decode().split("\n"):
        line = line.strip()
        if line and len(line) > 60 and all(c in '0123456789abcdef' for c in line):
            return len(line) // 2  # Return bytes, not hex chars
    return 0

# Test different input sizes to find split point
print("Probing for xargs split point...")
print(f"{'Lines':<8} {'LineLen':<8} {'InputKB':<10} {'OutputBytes':<12}")

for num_lines in [100, 500, 1000, 2000, 3000, 4000, 5000, 6000, 8000]:
    for line_len in [50, 100]:
        input_kb = (num_lines * (line_len + 1)) / 1024
        output_bytes = probe(num_lines, line_len)
        expected_single = (num_lines * (line_len + 1) + 50) // 16 * 16 + 16  # Rough estimate
        print(f"{num_lines:<8} {line_len:<8} {input_kb:<10.1f} {output_bytes:<12}")
