# Baby (Obfuscated) Flag Checker

**Category:** Rev  
**Points:** 500  
**Solves:** 0

## Description

All this obfuscation has left Han Shangyan seeing double. Even Grunt refuses to untangle this mess for him, so it's up to you to do the real _grunt_ work (hahaha get it???). 

Hint: This challenge can be solved without fully deobfuscating the script, but writing a deobfuscator might help you with the "ML Connoisseur" challenge...

Author: SteakEnthusiast

## Connection Info

_No connection info provided._

## Files

- `baby.py`

## Flag Format

`uoftctf{printable_string_here}`

## Solution

**Flag:** `uoftctf{d1d_y0u_m0nk3Y_p4TcH_d3BuG_r3v_0r_0n3_sh07_th15_w17h_4n_1LM_XD???}`

### Analysis

The script `baby.py` uses several obfuscation techniques:

1. **Similar Variable Names**: Variables use combinations of `g0GOsquiD`, `gOg0sQuId`, `G0g0sQu1D`, etc. that look similar but differ in capitalization
2. **Control Flow Flattening**: Functions use `while True` loops with state variables to obscure the actual logic
3. **XOR Encoding**: All strings and data are XOR encoded with computed keys

### Key Functions

All the confusingly-named functions ultimately perform simple XOR operations:
- `G0g0sQu1D_116510(a, b)` → `a ^ b`
- `g0GOsquiD(a, b)` → `a ^ b`
- `gOg0sQuId(a, b)` → `a ^ b`
- `G0G0SQU1D(a, b)` → `a + b`

### Solving Steps

1. **Execute the first ~200 lines** to get the actual function definitions
2. **Compute GgS** (the XOR key) = 125
3. **Extract G0gosQu1D** (the encoded flag chunks array)
4. **Decode each chunk** by XORing with GgS=125:
   - Chunk 0: `p4TcH_`
   - Chunk 1: `uoftctf{d1d_` (flag start)
   - Chunk 2: `XD???}` (flag end)
   - Chunk 3: `d3BuG_`
   - Chunk 4: `0n3_sh07_`
   - Chunk 5: `4n_1LM_`
   - Chunk 6: `r3v_0r_`
   - Chunk 7: `th15_w17h_`
   - Chunk 8: `y0u_m0nk3Y_`

5. **Brute force the correct ordering** (7! = 5040 permutations) or determine from script logic

### Solver Script

See `solve.py` for an automated solution and `deobfuscator.py` for a reusable deobfuscator.

---
