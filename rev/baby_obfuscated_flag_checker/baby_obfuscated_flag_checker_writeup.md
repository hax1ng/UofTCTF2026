# Baby (Obfuscated) Flag Checker - Writeup

**CTF:** UofTCTF 2026
**Category:** Reverse Engineering
**Points:** 500
**Difficulty:** Medium

## TL;DR

The challenge gives us a Python script that's been run through an obfuscator. All the variable names look almost identical (like `g0GOsquiD` vs `gOg0sQuId`), and everything is wrapped in confusing nested function calls. The flag is split into 9 chunks that are XOR-encoded and need to be put in the right order.

**Flag:** `uoftctf{d1d_y0u_m0nk3Y_p4TcH_d3BuG_r3v_0r_0n3_sh07_th15_w17h_4n_1LM_XD???}`

---

## First Look

Opening `baby.py`, we're greeted with... a mess. Here's a taste:

```python
def g0GOsquiD_37121(G0gosQuId, GOg0sQuiD):
    return ''.join((chr(G0g0squID ^ GOg0sQuiD) for G0g0squID in G0gosQuId))

def G0g0sQu1D_116510(gogoSQu1D, g0G0SQU1D):
    return gogoSQu1D ^ g0G0SQU1D
```

And it goes on for nearly 1000 lines of this. The variable names are designed to make you go cross-eyed - they're all variations of "squid" with different capitalizations and letter/number substitutions.

When you run it, you get a nice ASCII art banner asking for a flag:

```
  ____          ______     __  ______ _               _____    _____ _    _ ______ _____ _  ________ _____
 |  _ \   /\   |  _ \ \   / / |  ____| |        /\   / ____|  / ____| |  | |  ____/ ____| |/ /  ____|  __ \
 | |_) | /  \  | |_) \ \_/ /  | |__  | |       /  \ | |  __  | |    | |__| | |__ | |    | ' /| |__  | |__) |
 ...
Enter the flag:
```

---

## Understanding the Obfuscation

After staring at the code for a while, I noticed a few patterns:

### 1. Everything is XOR

Almost all those scary-looking functions just do XOR operations:

```python
def G0g0sQu1D_116510(a, b):
    return a ^ b  # That's it. Just XOR.

def g0GOsquiD(a, b):
    return a ^ b  # Same thing, different name

def gOg0sQuId(a, b):
    return a ^ b  # Yep, still XOR
```

There's also one that does addition:
```python
def G0G0SQU1D(a, b):
    return a + b
```

### 2. Control Flow Flattening

The code uses a technique called "control flow flattening" where normal code gets converted into a state machine:

```python
def some_function():
    state = 1234
    while True:
        if state == 1234:
            # do something
            state = 5678
            continue
        if state == 5678:
            # do something else
            state = 9012
            continue
        if state == 9012:
            return result
```

This makes it hard to follow the logic, but underneath it's still doing simple things.

### 3. Encoded Data

The flag data is stored in an array called `G0gosQu1D` - a 2D array with 9 sub-arrays (chunks). Each chunk contains numbers that, when XORed with a key, give us ASCII characters.

---

## The Solving Strategy

The hint said we don't need to fully deobfuscate the script. So instead of trying to understand every line, I focused on:

1. Finding the XOR key
2. Finding the encoded flag data
3. Decoding the chunks
4. Figuring out the right order

### Step 1: Get the Functions Working

The first ~200 lines of the script define all the helper functions. I just executed those directly:

```python
with open('baby.py', 'r') as f:
    lines = f.readlines()

exec(''.join(lines[:200]))  # Now I have all the functions
```

### Step 2: Find the XOR Key

The XOR key is stored in a variable called `GgS`. It's defined with a bunch of nested function calls:

```python
GgS = (G0G0SQU1D(gOg0sQuId(g0GOsquiD(...), ...), ...) ^ ...) + ... & ...
```

Looks scary, but since I already have the functions loaded, I can just evaluate it:

```python
GgS = 125  # That's what it evaluates to!
```

### Step 3: Decode the Chunks

The encoded flag is in `G0gosQu1D`. Each sub-array is a chunk of the flag:

```python
for i, chunk in enumerate(G0gosQu1D):
    decoded = ''.join(chr(v ^ 125) for v in chunk)
    print(f"Chunk {i}: {decoded}")
```

Output:
```
Chunk 0: p4TcH_
Chunk 1: uoftctf{d1d_
Chunk 2: XD???}
Chunk 3: d3BuG_
Chunk 4: 0n3_sh07_
Chunk 5: 4n_1LM_
Chunk 6: r3v_0r_
Chunk 7: th15_w17h_
Chunk 8: y0u_m0nk3Y_
```

Nice! We can see:
- Chunk 1 starts with `uoftctf{` - that's our flag prefix
- Chunk 2 ends with `}` - that's our flag suffix
- The middle chunks are words in leetspeak

### Step 4: Find the Right Order

We know chunk 1 goes first and chunk 2 goes last. The remaining 7 chunks can be in any order - that's 7! = 5040 possibilities.

I could try to reverse-engineer the exact comparison logic from the script... or I could just brute force it:

```python
from itertools import permutations
import subprocess

middle_chunks = [0, 3, 4, 5, 6, 7, 8]

for perm in permutations(middle_chunks):
    order = [1] + list(perm) + [2]
    flag = ''.join(chunks[i] for i in order)

    result = subprocess.run(['python3', 'baby.py'],
                          input=flag, capture_output=True, text=True)

    if 'You got the flag' in result.stdout:
        print(f"FLAG: {flag}")
        break
```

After a few seconds of testing permutations, we find the correct order!

---

## The Flag

Putting it all together:

```
uoftctf{d1d_y0u_m0nk3Y_p4TcH_d3BuG_r3v_0r_0n3_sh07_th15_w17h_4n_1LM_XD???}
```

In plain English: "did you monkey patch debug rev or one shot this with an LLM XD???"

The flag is a cheeky reference to:
- **Monkey patching** - a Python technique for modifying code at runtime
- **LLM** - Large Language Model (like ChatGPT)
- The question of whether you used an AI to help solve this challenge

---

## Tools & Scripts

I created a few helper scripts:

### `solve.py`
Automated solver that does everything above in one go.

### `deobfuscator.py`
A reusable deobfuscator for this style of obfuscation. The challenge hint mentioned it would help with "ML Connoisseur" - probably a harder challenge using the same obfuscation technique.

Usage:
```bash
python3 deobfuscator.py baby.py
```

---

## Lessons Learned

1. **Don't panic at obfuscated code** - It often looks scarier than it is. Start by identifying patterns.

2. **Execute, don't reverse** - Instead of manually tracing through obfuscated functions, just run them and see what they return.

3. **Brute force is valid** - When the search space is small (5040 permutations), just try them all.

4. **Read the hints** - The hint about "solving without fully deobfuscating" saved a lot of time.

---

## References

- [Grunt JavaScript Obfuscator](https://github.com/nickleus/grunt-contrib-obfuscator) - Similar obfuscation patterns (hence the "grunt work" pun in the description)
- [Control Flow Flattening](https://blog.quarkslab.com/deobfuscation-recovering-an-ollvm-protected-program.html) - Explanation of this obfuscation technique
- [Monkey Patching in Python](https://en.wikipedia.org/wiki/Monkey_patch) - What the flag is referencing

---

*Writeup by [Your Name] - UofTCTF 2026*
