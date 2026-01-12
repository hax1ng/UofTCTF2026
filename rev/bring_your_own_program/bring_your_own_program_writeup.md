# Bring Your Own Program - Writeup

**Category:** Reverse Engineering
**Points:** 500
**Solves:** 0
**Author:** SteakEnthusiast

## TL;DR

We're given a JavaScript VM that runs custom bytecode. The flag is stored at `/flag.txt` but the VM only lets us read files from `/data/public`. However, there's a sneaky inline cache vulnerability - by exploiting how the VM caches method lookups, we can trick it into giving us the "forbidden" file reader function and read the flag.

**Flag:** `uoftctf{c4ch3_m3_1n11n3_h0w_80u7_d4h??}`

---

## The Challenge

We're given a mysterious "emulator for an unknown architecture" - basically a custom virtual machine written in JavaScript. The code is heavily obfuscated, making it look like alphabet soup:

```javascript
'use strict';const q=require('fs'),t=require('path'),j=require('readline')...
```

Our job? Figure out how this VM works and write a program (in its bytecode format) that reads `/flag.txt`.

## Step 1: Deobfuscating the VM

First things first - let's figure out what all those weird variable names actually mean. After some careful analysis:

### The Configuration
```javascript
{
  "r": 64,      // max registers
  "c": 128,     // max constants
  "b": 16384,   // max bytecode size
  "s": 600000,  // max execution steps
  "sl": 512,    // max string length
  "a": 8        // max function arguments
}
```

### The Opcodes
The VM supports these instructions:

| Opcode | Name | Description |
|--------|------|-------------|
| 0x01 | LOAD_CONST | Load a constant into a register |
| 0x02 | LOAD_GLOBAL | Load a global variable (only "caps" allowed) |
| 0x20 | GET_PROP | Get a property from an object |
| 0x21 | GET_METHOD | Get a method (with inline caching!) |
| 0x30 | CALL | Call a function |
| 0x31 | RETURN | Return a value |
| 0x40 | ADD | Add two numbers |
| 0x60 | JUMP | Unconditional jump |
| 0x61 | JUMP_IF | Conditional jump |
| 0x70 | OPTIMIZE | Optimization hint (this is key!) |

### The Globals

The VM exposes a `caps` global object with this structure:

```
caps (F9)
├── key 1: String converter function
├── key 2: Math object (with pow function)
└── key 3: IO object (F7)
            └── parent: F6
                └── parent: F5
                    ├── key 10: F1 - reads files from /data/public ONLY
                    └── key 0:  F0 - reads files from ANYWHERE (including /flag.txt!)
```

Here's the catch: **only property keys {1, 2, 3, 4, 10, 11} are allowed**. Key 0 is blocked! So we can't just ask for the absolute file reader directly.

## Step 2: Finding the Vulnerability

After staring at the code for a while, I noticed something interesting about how `GET_METHOD` works.

### The Inline Cache

When you call `GET_METHOD`, the VM caches the result to make future lookups faster. But here's the thing - it caches the **slot index** (position in an internal array), not the actual key.

The cache entry looks like:
```javascript
{
  shape_id: <id of the object's shape>,
  key: 10,
  version: 1,
  depth: 2,        // how many parent objects to traverse
  slot_index: 0    // <-- THIS IS THE PROBLEM
}
```

### The OPTIMIZE Instruction

When you call `OPTIMIZE`, the VM converts a scope to "dynamic mode" and **sorts the internal slot array by key**:

**Before optimization:**
- Slot 0: F1 (key 10, the safe file reader)
- Slot 1: F0 (key 0, the forbidden file reader)

**After optimization (sorted by key):**
- Slot 0: F0 (key 0) - now at slot 0!
- Slot 1: F1 (key 10)

### The Version Counter Bug

Normally, when you modify something, the version counter should increment to invalidate the cache. But there's a bug!

The version only increments if the **scope where the property was found** has been "touched" (accessed). But when we traverse the parent chain (F7 → F6 → F5), we only mark the **starting object (F7)** as touched, not the scope where we found the property (F5)!

## Step 3: The Exploit

Here's the attack plan:

1. **Get the IO object**: Load `caps`, get property 3 to get F7
2. **Prime the cache**: Call `GET_METHOD` on F7 with key 10
   - Cache stores: slot_index=0 → returns F1 (safe reader)
3. **Trigger the sort**: Call `OPTIMIZE` on F7 with key 10
   - F5's slots get sorted: F0 now at slot 0, F1 at slot 1
   - Version doesn't increment because F5 wasn't "touched"!
4. **Hit the stale cache**: Call `GET_METHOD` on F7 with key 10 again
   - Cache hit! Uses slot_index=0 → returns F0 (forbidden reader)!
5. **Read the flag**: Call F0 with "/flag.txt"

The trick is using a loop so the same `GET_METHOD` instruction runs twice (once to prime, once to exploit).

## Step 4: Writing the Bytecode

Here's the program structure:

```
Registers:
  r0: caps global
  r1: IO object (F7)
  r2: file reader function
  r3: 'this' for function call
  r4: result
  r5: "/flag.txt" string
  r6: counter (starts at 0)
  r7: 1.0 (increment)

Constants:
  [0]: "caps"
  [1]: "/flag.txt"
  [2]: 0.0
  [3]: 1.0

Code:
  LOAD_GLOBAL r0 = caps
  LOAD_CONST r5 = "/flag.txt"
  LOAD_CONST r6 = 0.0
  LOAD_CONST r7 = 1.0
  GET_PROP r1 = r0[3]        ; get IO object

LOOP:
  GET_METHOD r2, r3 = r1[10] ; first time: primes cache
                             ; second time: cache hit, gets wrong function!
  JUMP_IF r6 != 0 → DONE
  OPTIMIZE r1[10]            ; reorder slots
  ADD r6 = r6 + r7           ; increment counter
  JUMP → LOOP

DONE:
  CALL r4 = r2(r3, r5)       ; call with "/flag.txt"
  RETURN r4
```

I wrote a quick assembler to generate the hex bytecode:

```javascript
// Final bytecode (82 bytes)
0804020400636170730209002f666c61672e74787401000000000000000001000000000000f03f02000001050101060201070320010003210203010a61060a0070010a4006060760edff3004020301053104
```

## Step 5: Getting the Flag

```bash
$ echo "0804020400636170730209002f666c61672e74787401000000000000000001000000000000f03f02000001050101060201070320010003210203010a61060a0070010a4006060760edff3004020301053104" | nc 35.245.96.82 5000
uoftctf{c4ch3_m3_1n11n3_h0w_80u7_d4h??}
```

## Lessons Learned

1. **Inline caches are tricky**: Caching by slot index instead of key can lead to type confusion when the underlying data structure changes.

2. **Version counters need to track the right thing**: The version counter only tracked accesses to the starting object, not the scope where properties were actually found.

3. **Obfuscation != Security**: Despite the heavy obfuscation, the core vulnerability was a logical flaw in the caching mechanism.

The flag is a play on "Cash me outside, how bout dat?" - fitting for a cache-based exploit!

## Files

- `chal.js` - The obfuscated VM
- `assembler.js` - My bytecode assembler (see solve script below)

## Solve Script

```javascript
const OPCODES = {
    LOAD_CONST: 0x01, LOAD_GLOBAL: 0x02, GET_PROP: 0x20,
    GET_METHOD: 0x21, CALL: 0x30, RETURN: 0x31,
    JUMP: 0x60, JUMP_IF: 0x61, ADD: 0x40, OPTIMIZE: 0x70,
};

function encodeFloat64(val) {
    const buf = Buffer.alloc(8);
    buf.writeDoubleLE(val);
    return [...buf];
}

function encodeString(str) {
    const bytes = Buffer.from(str, 'utf8');
    return [2, bytes.length & 0xff, bytes.length >> 8, ...bytes];
}

function encodeFloat(val) {
    return [1, ...encodeFloat64(val)];
}

// Build exploit
const constants = [
    encodeString("caps"),
    encodeString("/flag.txt"),
    encodeFloat(0.0),
    encodeFloat(1.0),
];

let code = [];
code.push(0x02, 0, 0);           // LOAD_GLOBAL r0 = caps
code.push(0x01, 5, 1);           // LOAD_CONST r5 = "/flag.txt"
code.push(0x01, 6, 2);           // LOAD_CONST r6 = 0.0
code.push(0x01, 7, 3);           // LOAD_CONST r7 = 1.0
code.push(0x20, 1, 0, 3);        // GET_PROP r1 = r0[3]
// LOOP:
code.push(0x21, 2, 3, 1, 10);    // GET_METHOD r2, r3 = r1[10]
code.push(0x61, 6, 10, 0);       // JUMP_IF r6 → DONE
code.push(0x70, 1, 10);          // OPTIMIZE r1[10]
code.push(0x40, 6, 6, 7);        // ADD r6 = r6 + r7
code.push(0x60, 0xed, 0xff);     // JUMP → LOOP (-19)
// DONE:
code.push(0x30, 4, 2, 3, 1, 5);  // CALL r4 = r2(r3, r5)
code.push(0x31, 4);              // RETURN r4

const bytecode = [8, 4, ...constants.flat(), ...code];
console.log(bytecode.map(b => b.toString(16).padStart(2, '0')).join(''));
```

---

*Writeup by solving the challenge during UofTCTF 2026*
