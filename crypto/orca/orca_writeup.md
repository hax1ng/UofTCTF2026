# Orca Writeup

**Category:** Crypto
**Points:** 500
**Solves:** 0
**Author:** SteakEnthusiast

## Challenge Description

> Orcas eat squids :(
>
> `nc 34.186.247.84 5000`

## TL;DR

Classic ECB byte-at-a-time oracle attack, but with a twist - the encrypted blocks come back shuffled and we can only request one block at a time. We recover the shuffle order, then leak the flag byte by byte.

## Flag

```
uoftctf{l37_17_b3_kn0wn_th4t_th3_0r4c13_h45_5p0k3N_ac9ae43a889d2461fa7039201b6a1a75}
```

## Initial Analysis

We're given a Python server that does some AES encryption. Let's break down what it does:

```python
class O:
    def __init__(self):
        self.k = get_random_bytes(16)          # Random AES key
        self.pl = int.from_bytes(os.urandom(1), "big") % 97  # Random prefix length (0-96)
        n = L // BS + 1  # 65 blocks
        self.q = list(range(n))
        # Fisher-Yates shuffle - creates a random permutation
        for i in range(n-1, 0, -1):
            j = int.from_bytes(os.urandom(2), "big") % (i+1)
            self.q[i], self.q[j] = self.q[j], self.q[i]
```

So when we connect, the server:
1. Generates a random 16-byte AES key
2. Picks a random prefix length between 0 and 96
3. Creates a random shuffle order for 65 blocks

When we send a query with an index and some hex data:

```python
def e(self, idx, u):
    u = u[:256]  # Our input, max 256 bytes
    p = os.urandom(self.pl)  # Fresh random prefix each time
    m = p + u + FLAG  # Message = prefix + our input + flag
    # Pad to 1024 bytes with random data
    if len(m) > L:
        m = m[:L]
    else:
        m += os.urandom(L - len(m))
    c = AES.new(self.k, AES.MODE_ECB).encrypt(pad(m))
    b = [c[i:i+BS] for i in range(0, len(c), BS)]  # Split into 16-byte blocks
    out = [b[i] for i in self.q]  # Shuffle the blocks!
    return out[idx]  # Return only ONE block
```

The message structure looks like this:
```
[random prefix (pl bytes)] [our input (up to 256 bytes)] [FLAG] [random padding]
```

This gets encrypted with **AES-ECB** mode, split into blocks, shuffled, and we get back just one block at index `idx`.

## The Vulnerability: ECB Mode

Here's the thing about ECB (Electronic Codebook) mode - it's deterministic. Same plaintext block + same key = same ciphertext block. Every. Single. Time.

This is famously visualized with the "ECB Penguin":

```
Original Image    ECB Encrypted    CBC Encrypted
   🐧                🐧               ▓▓▓▓
  (penguin)      (still visible)   (random noise)
```

The challenge name "Orca eats squids" is a hint - orcas eat **squids**, and this is a play on the ECB penguin (squids... calamari... squid mode... okay maybe I'm reaching but you get the idea).

## Attack Strategy

### Step 1: Find the Controlled Blocks

If we send 256 bytes of zeros (`\x00 * 256`), most of those zeros will form complete 16-byte blocks of just zeros. Since ECB is deterministic, all these zero blocks will encrypt to the same ciphertext!

```python
pattern = b"\x00" * 256
blocks = {}
for idx in range(65):
    blk = query(io, idx, pattern)
    if blk not in blocks:
        blocks[blk] = []
    blocks[blk].append(idx)
```

We found **15 indices** that all return the same ciphertext. These are our controlled zero blocks!

Why 15 and not 16? Because the random prefix (`pl`) isn't aligned to 16 bytes. If `pl % 16 = 1` (which it was), then:
- Block 0: 1 random byte + 15 of our zeros (not fully controlled)
- Blocks 1-15: All 16 of our zeros (fully controlled!)
- Block 16: 1 of our zeros + flag start

### Step 2: Figure Out the Prefix Alignment

We know we have 15 matching blocks, which tells us `pl % 16 != 0`. To find the exact value of `k = pl % 16`, we try different alignments:

```python
for k in range(1, 16):
    full_block_start = 16 - k  # Where our first full block starts in the input

    # Create pattern with unique markers at each full block position
    pattern = bytearray(256)
    for block_num in range(15):
        start = full_block_start + block_num * 16
        pattern[start:start + 16] = bytes([0x41 + block_num]) * 16

    # Query and check if we get 15 unique ciphertexts
    results = {query(io, idx, pattern) for idx in zero_indices}
    if len(results) == 15:
        print(f"Found k = {k}!")
        break
```

When `k = 1`, we get 15 unique blocks - bingo!

### Step 3: Recover the Permutation

Now we need to figure out which output index corresponds to which plaintext block. We do this by putting a unique marker in one block at a time:

```python
for block_pos in range(15):
    test_pattern = bytearray(256)
    start = full_block_start + block_pos * 16
    test_pattern[start:start + 16] = bytes([0xBB]) * 16  # Marker

    for idx in zero_indices:
        blk = query(io, idx, bytes(test_pattern))
        if blk != zero_ct:  # This block changed!
            perm[idx] = block_pos
            break
```

Now we have a mapping: `output_index -> plaintext_block_position`

### Step 4: The Classic Byte-at-a-Time Attack

This is where the magic happens. The idea is simple:

1. **Align the unknown byte**: Choose an input length so that `FLAG[0]` lands at the last position of a block we control.

2. **Get the target**: Query that block - it now contains `[padding][FLAG[0]]`

3. **Brute force**: Try all 256 possible values for `FLAG[0]`. Create a block with `[padding][guess]` and compare. When they match, we found the byte!

4. **Repeat**: Now we know `FLAG[0]`. Shift everything by one byte so `FLAG[1]` is at the end. The block becomes `[padding][FLAG[0]][FLAG[1]]`. Brute force again.

Here's the core logic:

```python
for flag_idx in range(100):
    # Calculate input length to align FLAG[flag_idx] at block boundary
    input_len = 16 * target_block + 15 - pl - flag_idx

    # Get target ciphertext (contains real flag byte)
    target_ct = query(io, target_out_idx, b"A" * input_len)

    # Brute force the unknown byte
    for guess in range(256):
        # Build comparison block: [padding][known_flag][guess]
        block_pattern = b"A" * (15 - flag_idx) + flag + bytes([guess])
        compare_input = build_input_with_pattern(block_pattern)
        compare_ct = query(io, target_out_idx, compare_input)

        if compare_ct == target_ct:
            flag += bytes([guess])
            print(f"Found: {chr(guess)}")
            break
```

## The Full Solve

Putting it all together:

```
[*] Finding zero blocks...
[*] Found 15 zero blocks
[+] k = 1
[*] Recovered 15 permutation entries

[*] Byte-by-byte attack with k=1
[+] Flag[0] = 'u'
[+] Flag[1] = 'o'
[+] Flag[2] = 'f'
[+] Flag[3] = 't'
[+] Flag[4] = 'c'
[+] Flag[5] = 't'
[+] Flag[6] = 'f'
[+] Flag[7] = '{'
...
[+] Flag[83] = '}'

FLAG: uoftctf{l37_17_b3_kn0wn_th4t_th3_0r4c13_h45_5p0k3N_ac9ae43a889d2461fa7039201b6a1a75}
```

The flag decodes to: "let it be known that the oracle has spoken" (in leetspeak) followed by a hash.

## Key Takeaways

1. **ECB mode is dangerous** - Never use it for anything that matters. The deterministic nature leaks information.

2. **Oracles are powerful** - Even getting just one block at a time was enough to leak the entire flag.

3. **Shuffling doesn't help** - The permutation just added extra steps, but since it's fixed per session, we can recover it.

4. **Random prefixes complicate but don't prevent** - We just needed to figure out the alignment first.

## Files

- `solve.py` - Full exploit script
- `server.py` - Challenge source code

## References

- [ECB Penguin](https://blog.filippo.io/the-ecb-penguin/)
- [Byte-at-a-time ECB decryption](https://cryptopals.com/sets/2/challenges/12)
