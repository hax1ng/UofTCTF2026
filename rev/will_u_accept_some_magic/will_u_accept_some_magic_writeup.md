# Will U Accept Some Magic? - Writeup

**CTF:** UofTCTF 2026
**Category:** Reverse Engineering
**Points:** 304
**Solves:** 10

## TL;DR

Kotlin compiled to WebAssembly with the new GC (Garbage Collection) proposal. Extract the expected password characters by finding the "get expected char" functions in the Processor method tables. Password: `0QGFCBREENDFDONZRC39BDS3DMEH3E`

**Flag:** `uoftctf{0QGFCBREENDFDONZRC39BDS3DMEH3E}`

---

## The Challenge

We're given a `program.wasm` file and a `runner.mjs` to execute it. Running it prompts for a password:

```
$ node runner.mjs
Enter password:
test
You typed: test
Password: INCORRECT
```

The hint says: *"How does Kotlin compile to wasm so well? Where did my heap go?"*

This is a big clue - it's pointing us to **WASM GC** (WebAssembly Garbage Collection), a relatively new proposal that lets languages like Kotlin compile to WebAssembly without needing to manage their own heap memory. Instead of a linear memory heap, it uses GC-managed structs and arrays.

## Initial Recon

First things first - let's figure out what we're dealing with.

```bash
$ file program.wasm
program.wasm: WebAssembly (wasm) binary module version 0x1 (MVP)

$ wc -c program.wasm
38752 program.wasm
```

About 38KB of WebAssembly bytecode. Let's try to disassemble it with the standard tools:

```bash
$ wasm2wat program.wasm -o program.wat
error: expected valid field type (got -0x12)
```

Oof. Standard `wasm2wat` chokes on WASM GC types. The `-0x12` error is because WASM GC introduces new type encodings that older tools don't understand.

### Getting the Right Tools

We need `wasm-tools` from the Bytecode Alliance, which has proper WASM GC support:

```bash
$ cargo install wasm-tools
$ wasm-tools print program.wasm > program_full.wat
```

Now we have a 10,000 line WAT (WebAssembly Text format) file to dig through.

## Understanding the Structure

Skimming through the disassembly, we find some interesting strings:

```
"Password: CORRECT!"   @ offset 6668
"Password: INCORRECT"  @ offset 6704
```

And a length check that tells us the password is **30 characters**:

```wat
local.get 0
i32.const 30
i32.ne
if ;; label = @7
  ;; throws error - wrong length
end
;; prints "Password: CORRECT!"
```

### The Processor Pattern

The binary uses a pattern where there are 30 "Processor" objects, one for each password position. Each Processor is responsible for validating a single character.

Looking at the globals section, we find:
- **Globals 49-78**: Processor objects for positions 0-29
- **Globals 134, 184-212**: Method tables (vtables) for each Processor

Each method table is a struct with function references:

```wat
(global (;184;) (ref 27)
  ref.null none
  ref.func 55      ;; field 1: some utility
  ref.func 143     ;; field 2: GET EXPECTED CHAR FUNCTION <-- this is what we want!
  ref.func 144     ;; field 3: some hash function
  ref.func 145     ;; field 4: validation function
  ref.func 146     ;; field 5: error handler
  struct.new 27)
```

Field 2 of each method table contains a function that returns the **expected ASCII character** for that position!

## Extracting the Password

Now comes the fun part. Let's find all these "get expected char" functions and see what they return.

Looking at function 143 (used by the first Processor in global 184):

```wat
(func (;143;) (type 9) (param (ref null 5)) (result i32)
  i32.const 81
)
```

It just returns `81`, which is ASCII for `'Q'`. Simple!

Let's map out all 30 Processors:

| Global | Char Func | Returns | Character |
|--------|-----------|---------|-----------|
| 134    | func 139  | 48      | '0'       |
| 184    | func 143  | 81      | 'Q'       |
| 185    | func 147  | 71      | 'G'       |
| 186    | func 151  | 70      | 'F'       |
| 187    | func 155  | 67      | 'C'       |
| 188    | func 159  | 66      | 'B'       |
| 189    | func 163  | 82      | 'R'       |
| 190    | func 167  | 69      | 'E'       |
| 191    | func 167  | 69      | 'E'       |
| 192    | func 174  | 78      | 'N'       |
| 193    | func 178  | 68      | 'D'       |
| 194    | func 151  | 70      | 'F'       |
| 195    | func 178  | 68      | 'D'       |
| 196    | func 188  | 79      | 'O'       |
| 197    | func 174  | 78      | 'N'       |
| 198    | func 195  | 90      | 'Z'       |
| 199    | func 163  | 82      | 'R'       |
| 200    | func 155  | 67      | 'C'       |
| 201    | func 205  | 51      | '3'       |
| 202    | func 209  | 57      | '9'       |
| 203    | func 159  | 66      | 'B'       |
| 204    | func 178  | 68      | 'D'       |
| 205    | func 219  | 83      | 'S'       |
| 206    | func 205  | 51      | '3'       |
| 207    | func 178  | 68      | 'D'       |
| 208    | func 229  | 77      | 'M'       |
| 209    | func 167  | 69      | 'E'       |
| 210    | func 236  | 72      | 'H'       |
| 211    | func 205  | 51      | '3'       |
| 212    | func 167  | 69      | 'E'       |

Reading down the Character column: **`0QGFCBREENDFDONZRC39BDS3DMEH3E`**

## Verification

```bash
$ echo '0QGFCBREENDFDONZRC39BDS3DMEH3E' | node runner.mjs
Enter password:
You typed: 0QGFCBREENDFDONZRC39BDS3DMEH3E
Password: CORRECT!
```

## Flag

```
uoftctf{0QGFCBREENDFDONZRC39BDS3DMEH3E}
```

---

## Lessons Learned

1. **WASM GC is different**: Traditional WASM reversing expects linear memory with a heap. WASM GC uses managed structs and arrays instead - "where did my heap go?" indeed!

2. **Use the right tools**: Standard `wasm2wat` can't handle WASM GC. The Bytecode Alliance's `wasm-tools` is your friend.

3. **Look for patterns**: Once you recognize the Processor/vtable pattern, extracting the password becomes straightforward - just find where each Processor stores its expected character.

4. **Kotlin + WASM GC**: This is likely how we'll see more Kotlin (and other GC languages) compiled to WebAssembly in the future. Good to get familiar with it now!

## Scripts Used

Quick Python script to extract the password automatically:

```python
import re

with open('program_full.wat', 'r') as f:
    content = f.read()

# Find functions that return constants
func_returns = {}
pattern = r'\(func \(;(\d+);\) \(type 9\).*?\(result i32\)\s+i32\.const (\d+)\s+\)'
for match in re.finditer(pattern, content, re.DOTALL):
    func_returns[int(match.group(1))] = int(match.group(2))

# Find Processor method tables
global_pattern = r'\(global \(;(\d+);\) \(ref 27\) ref\.null none ref\.func \d+ ref\.func (\d+)'
processors = [(int(m.group(1)), int(m.group(2)))
              for m in re.finditer(global_pattern, content)]

# Build password
password = ''.join(chr(func_returns.get(f, ord('?'))) for _, f in sorted(processors))
print(f"Password: {password}")
```

---

*Good challenge! The WASM GC angle made it unique and educational.*
