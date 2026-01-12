#!/usr/bin/env python3
"""
Solver for Baby (Obfuscated) Flag Checker
UofTCTF 2026
"""

import subprocess
import itertools

def get_functions_from_script(script_path):
    """Execute the first 200 lines of baby.py to get function definitions."""
    with open(script_path, 'r') as f:
        lines = f.readlines()

    exec_globals = {}
    exec(''.join(lines[:200]), exec_globals)
    return exec_globals

def compute_gss(funcs):
    """Compute the GgS XOR key using the actual functions."""
    g0GOsquiD = funcs['g0GOsquiD']
    G0g0sQu1D_116510 = funcs['G0g0sQu1D_116510']
    gOg0sQuId = funcs['gOg0sQuId']
    G0G0SQU1D = funcs['G0G0SQU1D']

    GgS = (G0G0SQU1D(gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(2882, 3193), G0g0sQu1D_116510(4176, 2031)), g0GOsquiD(G0g0sQu1D_116510(8338, 2794), G0g0sQu1D_116510(1132, 9588))), gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(3235, 905), G0g0sQu1D_116510(15244, 9202)), g0GOsquiD(G0g0sQu1D_116510(5839, 2318), G0g0sQu1D_116510(12537, 9170)))) ^ G0G0SQU1D(gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(1275, 4667), G0g0sQu1D_116510(5377, 3200)), g0GOsquiD(G0g0sQu1D_116510(13661, 2411), G0g0sQu1D_116510(13724, 5566))), gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(13573, 8631), G0g0sQu1D_116510(988, 8707)), g0GOsquiD(G0g0sQu1D_116510(5305, 8962), G0g0sQu1D_116510(3351, 7336))))) + G0G0SQU1D(gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(5638, 3279), G0g0sQu1D_116510(13805, 9021)), g0GOsquiD(G0g0sQu1D_116510(10171, 9390), G0g0sQu1D_116510(5841, 781))), gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(2510, 2544), G0g0sQu1D_116510(3729, 4810)), g0GOsquiD(G0g0sQu1D_116510(642, 8037), G0g0sQu1D_116510(7340, 2025)))) & G0G0SQU1D(gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(15493, 5868), G0g0sQu1D_116510(2298, 6433)), g0GOsquiD(G0g0sQu1D_116510(14326, 8028), G0g0sQu1D_116510(2776, 1008))), gOg0sQuId(g0GOsquiD(G0g0sQu1D_116510(6817, 4208), G0g0sQu1D_116510(11385, 8720)), g0GOsquiD(G0g0sQu1D_116510(8026, 3069), G0g0sQu1D_116510(152, 2632))))

    return GgS

def extract_encoded_array(script_path, funcs):
    """Extract and evaluate the G0gosQu1D array."""
    with open(script_path, 'r') as f:
        content = f.read()

    for line in content.split('\n'):
        if 'G0gosQu1D = [[' in line and 'G0G0SQU1D' in line:
            start = line.find('[[')
            array_str = line[start:]
            bracket_count = 0
            for i, c in enumerate(array_str):
                if c == '[':
                    bracket_count += 1
                elif c == ']':
                    bracket_count -= 1
                    if bracket_count == 0:
                        array_str = array_str[:i+1]
                        break
            return eval(array_str, funcs)
    return None

def decode_chunks(encoded_array, xor_key):
    """Decode all chunks using the XOR key."""
    chunks = {}
    for i, chunk in enumerate(encoded_array):
        decoded = ''.join(chr(v ^ xor_key) for v in chunk)
        chunks[i] = decoded
    return chunks

def find_flag(chunks, script_path):
    """Find the correct flag ordering by brute force."""
    # Chunk 1 starts with uoftctf{, chunk 2 ends with }
    middle = [0, 3, 4, 5, 6, 7, 8]

    for perm in itertools.permutations(middle):
        order = [1] + list(perm) + [2]
        flag = ''.join(chunks[i] for i in order)

        result = subprocess.run(
            ['python3', script_path],
            input=flag,
            capture_output=True,
            text=True,
            timeout=5
        )

        if 'You got the flag' in result.stdout or 'Correct' in result.stdout:
            return flag, order

    return None, None

def main():
    script_path = 'baby.py'

    print("[*] Loading functions from baby.py...")
    funcs = get_functions_from_script(script_path)

    print("[*] Computing XOR key (GgS)...")
    gss = compute_gss(funcs)
    print(f"    GgS = {gss}")

    print("[*] Extracting encoded flag array...")
    encoded_array = extract_encoded_array(script_path, funcs)
    print(f"    Found {len(encoded_array)} chunks")

    print("[*] Decoding chunks...")
    chunks = decode_chunks(encoded_array, gss)
    for i, chunk in chunks.items():
        print(f"    Chunk {i}: {chunk}")

    print("[*] Finding correct flag ordering...")
    flag, order = find_flag(chunks, script_path)

    if flag:
        print(f"\n[+] FLAG FOUND!")
        print(f"    Order: {order}")
        print(f"    Flag: {flag}")
    else:
        print("[-] Flag not found")

if __name__ == '__main__':
    main()
