# Symbol of Hope - UofTCTF 2026 Writeup

**Category:** Reverse Engineering
**Points:** 500
**Solves:** 0 (during competition)

## TL;DR

A flag checker binary with 4,200+ chained transformation functions. Each of the 42 flag bytes gets processed by ~100 functions performing operations like multiply, add, XOR, rotate, etc. We parsed the assembly patterns, built a solver to reverse the transformations, and brute-forced each byte position.

**Flag:** `uoftctf{5ymb0l1c_3x3cu710n_15_v3ry_u53ful}`

---

## Initial Analysis

We're given a binary called `checker` (packed) which we first unpacked to get `checker_unpacked`. Running it:

```bash
$ echo "test" | ./checker_unpacked
No
$ echo "uoftctf{test_flag_here_placeholder_text}" | ./checker_unpacked
No
```

It's a classic flag checker - give it the right 42-character input, get "Yes".

## The Structure

Looking at the binary in a disassembler, we found something wild: **4,201 functions** named `f_0` through `f_4200`. Each function:

1. Takes a pointer to a 42-byte buffer
2. Reads one byte at a specific offset (0-41)
3. Performs some transformation on that byte
4. Writes the result back
5. Calls the next function in the chain

The final function `f_4200` does a `memcmp` against a hardcoded 42-byte expected array.

So the structure is:
```
input → f_0 → f_1 → f_2 → ... → f_4199 → f_4200(memcmp) → Yes/No
```

Each of the 42 byte positions has exactly 100 functions operating on it throughout the chain. That's 4,200 transformations total.

## The Transformations

By analyzing the assembly patterns, we identified these operations:

| Operation | Description | Example |
|-----------|-------------|---------|
| `add(n)` | Add constant | `val + 0x42` |
| `sub(n)` | Subtract constant | `val - 0x20` |
| `xor(n)` | XOR with constant | `val ^ 0x55` |
| `mul(n)` | Multiply | `val * 13` |
| `muladd(n,m)` | Multiply then add | `val * 7 + 0x10` |
| `mulsub(n,m)` | Multiply then subtract | `val * 11 - 0x20` |
| `neg` | Negate | `-val` |
| `not` | Bitwise NOT | `~val` |
| `rol8(n)` | Rotate left | bits rotate |
| `ror8(n)` | Rotate right | bits rotate |
| `nibble_swap` | Swap nibbles | `0xAB → 0xBA` |
| `rsub(n)` | Reverse subtract | `n - val` |
| `add1mul(n)` | Add 1, then multiply | `(val + 1) * n` |

The tricky part: multiplication was often implemented using shifts and adds instead of `imul`. For example:

```asm
; val * 11 = val * 8 + val * 2 + val
shl    $0x2,%eax      ; val * 4
add    %edx,%eax      ; val * 5  (4 + 1)
add    %eax,%eax      ; val * 10 (5 * 2)
add    %eax,%edx      ; val * 11 (10 + 1, result in edx)
```

Different functions used different register variants (`%ecx` vs `%edx`), making pattern matching fun.

## Building the Solver

Our approach:

1. **Parse all functions** using `objdump -d` output
2. **Identify which byte** each function operates on (from the `add $0xN,%rax` offset)
3. **Detect the operation** by matching assembly patterns
4. **Group by position** - 100 operations per byte position
5. **Brute force** - for each position, try all 256 input values and see which one produces the expected output after all 100 transformations

```python
# Simplified solver logic
for position in range(42):
    ops = transforms[position]  # 100 operations for this position
    expected = expected_array[position]

    for input_byte in range(256):
        val = input_byte
        for op, arg1, arg2 in ops:
            val = apply_op(val, op, arg1, arg2)

        if val == expected:
            flag[position] = chr(input_byte)
            break
```

## The Debugging Journey

The solver didn't work immediately. We had to fix several pattern mismatches:

### Issue 1: Register Variants
Same operation, different registers:
```asm
; Pattern A (uses %ecx)
shl    $0x3,%eax
add    %ecx,%eax     ; val * 9

; Pattern B (uses %edx) - we were missing this!
shl    $0x3,%eax
add    %edx,%eax     ; also val * 9
```

### Issue 2: Negation with Addition
```asm
shl    $0x3,%eax      ; val * 8
add    %edx,%eax      ; val * 9
neg    %eax           ; val * (-9)
add    $0x73,%eax     ; val * (-9) + 0x73
```
We needed to detect the `add` after `neg` for the offset.

### Issue 3: Order Matters!
`mul*11` vs `mul*13` have similar instructions but different order:
```asm
; mul*11: shl FIRST
shl    $0x2,%eax      ; * 4
add    %edx,%eax      ; * 5
add    %eax,%eax      ; * 10
add    %eax,%edx      ; * 11

; mul*13: add %eax,%eax FIRST
add    %eax,%eax      ; * 2
add    %edx,%eax      ; * 3
shl    $0x2,%eax      ; * 12
add    %eax,%edx      ; * 13
```

We fixed this by checking instruction positions in the text.

## GDB Tracing

When stuck, we used GDB to trace actual values:

```gdb
break f_1618
run < test_input.txt
print/x *(unsigned char*)($rdi+14)  # Print byte 14 at this checkpoint
continue
```

By comparing GDB's actual values with our solver's predicted values, we could pinpoint exactly which function was being misparsed.

## The Flag Reveals Itself

As we fixed patterns, the flag emerged:

```
uoftctf{5ymb0l@c_3x3cuXXXXXXXXXXXXXXXXXXXX  (early)
uoftctf{5ymb0l1c_3x3cu7[e1]0n...           (getting there)
uoftctf{5ymb0l1c_3x3cu710n_15_v3ry_u53ful} (final!)
```

## Verification

```bash
$ printf 'uoftctf{5ymb0l1c_3x3cu710n_15_v3ry_u53ful}' | ./checker_unpacked
Yes
```

## Key Takeaways

1. **Pattern matching is tedious** - x86 has many ways to do the same operation
2. **GDB is your friend** - when static analysis fails, trace dynamically
3. **Binary search debugging** - narrow down the problem by checking at intervals
4. **The flag was a hint** - "symbolic execution is very useful" (but we solved it with brute force + pattern matching instead!)

## Files

- `solve_v8.py` - Final solver script
- `checker_unpacked` - The unpacked binary

---

*Writeup by solving with Claude Code + Binary Ninja MCP*
