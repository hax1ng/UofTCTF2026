#!/usr/bin/env python3
from pwn import *
import base64

context.log_level = 'error'

HOST = "34.186.247.84"
PORT = 5000

BS = 16
M = 256
N = 65

def query(io, idx, data=b""):
    io.recvuntil(b"> ")
    io.sendline(f"{idx}:{data.hex()}".encode())
    resp = io.recvline().strip()
    return base64.b64decode(resp) if resp != b"error" else None

def find_zero_blocks(io):
    pattern = b"\x00" * M
    blocks = {}
    for idx in range(N):
        blk = query(io, idx, pattern)
        if blk:
            if blk not in blocks:
                blocks[blk] = []
            blocks[blk].append(idx)

    groups = sorted(blocks.items(), key=lambda x: -len(x[1]))
    if groups and len(groups[0][1]) > 1:
        return groups[0][1], groups[0][0]
    return [], None

def find_k_and_permutation(io, zero_indices, zero_ct):
    print(f"[*] Finding k and permutation...")

    for k in range(1, 16):
        full_block_start = 16 - k
        pattern = bytearray(M)
        for block_num in range(15):
            start = full_block_start + block_num * 16
            if start + 16 <= M:
                pattern[start:start + 16] = bytes([0x41 + block_num]) * 16

        results = {}
        for idx in zero_indices:
            blk = query(io, idx, bytes(pattern))
            results[idx] = blk

        if len(set(results.values())) == 15:
            print(f"[+] k = {k}")

            # Recover permutation with more robust detection
            perm = {}

            # Method 1: Use unique markers for each block
            for block_pos in range(15):
                if len(perm) == 15:
                    break

                test_pattern = bytearray(M)
                start = full_block_start + block_pos * 16
                if start + 16 <= M:
                    # Use unique marker for this position
                    test_pattern[start:start + 16] = bytes([0xDD + block_pos]) * 16

                # Query ALL zero indices (not just until we find one)
                for idx in zero_indices:
                    if idx in perm:
                        continue  # Already mapped

                    blk = query(io, idx, bytes(test_pattern))
                    if blk != zero_ct:
                        perm[idx] = block_pos
                        # Don't break - continue checking other indices
                        # Just take the first one we find
                        break

            # Method 2: If we didn't get all 15, try with different marker
            if len(perm) < 15:
                print(f"[*] First pass got {len(perm)}, trying second pass...")
                for block_pos in range(15):
                    if block_pos in perm.values():
                        continue  # Already have this position

                    test_pattern = bytearray(M)
                    start = full_block_start + block_pos * 16
                    if start + 16 <= M:
                        test_pattern[start:start + 16] = bytes([0xFF]) * 16

                    for idx in zero_indices:
                        if idx in perm:
                            continue

                        blk = query(io, idx, bytes(test_pattern))
                        if blk != zero_ct:
                            perm[idx] = block_pos
                            break

            print(f"[*] Recovered {len(perm)} permutation entries: positions {sorted(perm.values())}")
            return k, perm

    return None, None

def byte_by_byte_attack_multi_pl(io, k, perm, zero_ct, zero_indices):
    """Try multiple pl values."""
    print(f"\n[*] Byte-by-byte attack with k={k}")

    rev_perm = {pos: idx for idx, pos in perm.items()}
    print(f"[*] Block positions available: {sorted(rev_perm.keys())}")

    possible_pl = [k + 16 * i for i in range(6) if k + 16 * i <= 96]
    print(f"[*] Possible pl values: {possible_pl}")

    for pl in possible_pl:
        print(f"\n[*] Trying pl = {pl}...")

        flag = b""
        consecutive_failures = 0

        for flag_idx in range(16):
            found_block = False
            target_block = None
            input_len = None

            # Try all blocks to find a valid one
            for B in range(1, 16):
                if B - 1 not in rev_perm:
                    continue

                test_input_len = 16 * B + 15 - pl - flag_idx
                if 0 < test_input_len <= M:
                    target_block = B
                    input_len = test_input_len
                    found_block = True
                    break

            if not found_block:
                consecutive_failures += 1
                if consecutive_failures >= 3:
                    break
                continue

            target_out_idx = rev_perm[target_block - 1]
            target_input = b"A" * input_len
            target_ct = query(io, target_out_idx, target_input)

            if target_ct is None:
                consecutive_failures += 1
                continue

            compare_block_user_start = 16 * target_block - pl

            found = False
            for guess in range(256):
                compare_input = bytearray(M)
                for i in range(M):
                    compare_input[i] = ord('A')

                block_pattern = b"A" * (15 - flag_idx) + flag + bytes([guess])
                if len(block_pattern) != 16:
                    continue

                for i in range(16):
                    if 0 <= compare_block_user_start + i < M:
                        compare_input[compare_block_user_start + i] = block_pattern[i]

                compare_ct = query(io, target_out_idx, bytes(compare_input))

                if compare_ct == target_ct:
                    flag += bytes([guess])
                    c = chr(guess) if 32 <= guess < 127 else f"\\x{guess:02x}"
                    print(f"  [+] Flag[{flag_idx}] = '{c}'")
                    found = True
                    consecutive_failures = 0
                    break

            if not found:
                consecutive_failures += 1
                if consecutive_failures >= 3:
                    break

        if flag.startswith(b"uoftctf{") or (len(flag) >= 8 and all(32 <= b < 127 for b in flag)):
            print(f"\n[+] Valid flag found with pl={pl}: {flag}")
            return full_recovery(io, k, pl, perm, zero_ct)

        print(f"  Got: {flag} - doesn't look like flag")

    return b""

def full_recovery(io, k, pl, perm, zero_ct):
    """Full flag recovery with known pl."""
    print(f"\n[*] Full recovery with pl={pl}...")

    rev_perm = {pos: idx for idx, pos in perm.items()}
    flag = b""

    for flag_idx in range(100):
        found_block = False
        target_block = None
        input_len = None

        for B in range(1, 16):
            if B - 1 not in rev_perm:
                continue
            test_input_len = 16 * B + 15 - pl - flag_idx
            if 0 < test_input_len <= M:
                target_block = B
                input_len = test_input_len
                found_block = True
                break

        if not found_block:
            print(f"\n[!] Cannot align flag_idx={flag_idx}")
            break

        target_out_idx = rev_perm[target_block - 1]
        target_input = b"A" * input_len
        target_ct = query(io, target_out_idx, target_input)

        compare_block_user_start = 16 * target_block - pl

        # The block pattern is: [padding][known_flag_suffix][guess]
        # For flag_idx characters, we have flag_idx bytes of known flag
        # Block = 16 bytes = (15 - flag_idx) padding + (flag_idx) known + (1) guess
        # But this only works for flag_idx <= 15

        # For flag_idx >= 16, we need to use the last 15 bytes of flag
        known_part = flag if len(flag) <= 15 else flag[-(15):]
        padding_len = 15 - len(known_part)

        found = False
        for guess in range(256):
            compare_input = bytearray(M)
            for i in range(M):
                compare_input[i] = ord('A')

            block_pattern = b"A" * padding_len + known_part + bytes([guess])
            if len(block_pattern) != 16:
                # Adjust if needed
                block_pattern = block_pattern[-16:]

            for i in range(16):
                if 0 <= compare_block_user_start + i < M:
                    compare_input[compare_block_user_start + i] = block_pattern[i]

            compare_ct = query(io, target_out_idx, bytes(compare_input))

            if compare_ct == target_ct:
                flag += bytes([guess])
                c = chr(guess) if 32 <= guess < 127 else f"\\x{guess:02x}"
                print(f"[+] Flag[{flag_idx}] = '{c}' | {flag}")
                found = True
                break

        if not found:
            print(f"[!] Could not find byte at index {flag_idx}")
            break

        if flag.endswith(b"}"):
            break

    return flag

def main():
    max_retries = 5
    for attempt in range(max_retries):
        print(f"\n{'='*50}")
        print(f"[*] Attempt {attempt + 1}/{max_retries}")
        print(f"{'='*50}")

        try:
            io = remote(HOST, PORT)
            print("[*] Connected")

            print("\n[*] Finding zero blocks...")
            zero_indices, zero_ct = find_zero_blocks(io)
            print(f"[*] Found {len(zero_indices)} zero blocks")

            if len(zero_indices) < 15:
                print("[-] Not enough zero blocks, retrying...")
                io.close()
                continue

            k, perm = find_k_and_permutation(io, zero_indices, zero_ct)

            if k is None:
                print("[-] Could not determine k, retrying...")
                io.close()
                continue

            # Check if we have enough permutation entries
            positions_found = set(perm.values())
            missing_positions = set(range(15)) - positions_found

            if len(missing_positions) > 5:
                print(f"[-] Too many missing positions: {missing_positions}, retrying...")
                io.close()
                continue

            print(f"[*] k = {k}, permutation has {len(perm)} entries")

            flag = byte_by_byte_attack_multi_pl(io, k, perm, zero_ct, zero_indices)

            io.close()

            if flag and len(flag) > 8:
                print(f"\n{'='*50}")
                print(f"[+] FLAG: {flag.decode() if flag else 'None'}")
                print(f"{'='*50}")
                return

        except Exception as e:
            print(f"[-] Error: {e}")
            try:
                io.close()
            except:
                pass
            continue

    print("[-] Failed after all retries")

if __name__ == "__main__":
    main()
