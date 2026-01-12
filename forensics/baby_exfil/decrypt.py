#!/usr/bin/env python3
import os
import re

key = "G0G0Squ1d3Ncrypt10n"

def xor_decrypt(data, key):
    result = bytearray()
    for i in range(len(data)):
        result.append(data[i] ^ ord(key[i % len(key)]))
    return bytes(result)

# Process the multipart upload files
upload_files = ['upload', 'upload(2)', 'upload(4)', 'upload(6)', 'upload(8)']
extracted_dir = './extracted_http'
output_dir = './decrypted'

os.makedirs(output_dir, exist_ok=True)

for upload_file in upload_files:
    filepath = os.path.join(extracted_dir, upload_file)
    if not os.path.exists(filepath):
        print(f"File not found: {filepath}")
        continue

    with open(filepath, 'rb') as f:
        content = f.read().decode('utf-8', errors='ignore')

    # Find filename from Content-Disposition
    filename_match = re.search(r'filename="([^"]+)"', content)
    if not filename_match:
        print(f"No filename found in {upload_file}")
        continue

    original_filename = filename_match.group(1)
    print(f"Processing: {original_filename}")

    # Find the hex data (after the double newline following headers)
    parts = content.split('\r\n\r\n', 1)
    if len(parts) < 2:
        print(f"Could not parse {upload_file}")
        continue

    hex_data = parts[1].strip()
    # Remove the boundary at the end if present
    if '--' in hex_data:
        hex_data = hex_data.split('--')[0].strip()

    try:
        # Convert hex to bytes
        encrypted_bytes = bytes.fromhex(hex_data)

        # Decrypt
        decrypted = xor_decrypt(encrypted_bytes, key)

        # Save decrypted file
        output_path = os.path.join(output_dir, f"decrypted_{original_filename}")
        with open(output_path, 'wb') as f:
            f.write(decrypted)

        print(f"  Saved: {output_path} ({len(decrypted)} bytes)")

        # Check file type
        if decrypted[:8] == b'\x89PNG\r\n\x1a\n':
            print(f"  Type: PNG image")
        elif decrypted[:2] == b'\xff\xd8':
            print(f"  Type: JPEG image")
        elif decrypted[:4] == b'PK\x03\x04':
            print(f"  Type: DOCX/ZIP file")

        # Check for flag patterns
        if b'uoftctf' in decrypted.lower() or b'flag' in decrypted.lower():
            print(f"  *** POTENTIAL FLAG FOUND ***")

        # Check strings in the file
        strings = re.findall(rb'[\x20-\x7e]{4,}', decrypted)
        interesting = [s for s in strings if b'flag' in s.lower() or b'uoft' in s.lower() or b'ctf' in s.lower()]
        if interesting:
            print(f"  Interesting strings: {interesting[:5]}")

    except Exception as e:
        print(f"  Error processing: {e}")

print("\nDone! Check the decrypted directory.")
