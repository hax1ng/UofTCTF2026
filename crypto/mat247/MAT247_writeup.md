# MAT247 Writeup

**CTF:** UofTCTF 2026
**Category:** Crypto
**Points:** 500
**Solves:** 0 (at time of solve)
**Flag:** `uoftctf{jus7_4_s1mple_tr4nslation_t0_GF(p^12)}`

---

## TL;DR

The challenge encodes each bit of the flag as a 12x12 matrix. Bit `1` gives you a power of matrix A, while bit `0` gives you a "random" matrix that commutes with A. We can tell them apart by checking if the determinant belongs to a specific mathematical subgroup. Decode all 368 bits, fix a couple statistical errors, and get the flag.

---

## The Challenge

We're given:
- `chall.py` - the encryption script
- `output.txt` - 368 matrices (one per bit of the flag)

Here's the important part of `chall.py`:

```python
A = GF([...])  # A 12x12 matrix over a prime field

for b in bits:
    if b == '0':
        print(gen_commuting_matrix(A))  # Mystery function
    else:
        print(np.linalg.matrix_power(A, random.randrange(p**12 - 1)))
```

So for each bit:
- **Bit = 1:** Output A raised to some random huge power
- **Bit = 0:** Output some matrix that "commutes" with A (meaning MA = AM)

Our job: figure out which matrices are powers of A and which aren't.

---

## The Hint

The README gives us a cryptic math hint:

> "If V admits a T-cyclic vector, and ST=TS, show that S = p(T) for some polynomial T."

This is actually a theorem from linear algebra (you'd learn it in a course like... MAT247). In plain English:

**If a matrix A is "nice enough" (has an irreducible characteristic polynomial), then ANY matrix that commutes with A must be a polynomial in A.**

This means both the `1` bits AND the `0` bits produce matrices that are polynomials in A. They're all living in the same mathematical structure!

---

## The Math (Don't Panic)

Here's the key insight, explained simply:

### The Setup
- We have a 12x12 matrix A over a prime field F_p (where p is a 128-bit prime)
- A has an **irreducible** characteristic polynomial of degree 12
- This means the set of all polynomials in A forms a **finite field** with p^12 elements

Think of it like this: normally we work with regular numbers. But here, we're working in a special number system where "numbers" are 12x12 matrices, and they follow the same rules as a giant finite field.

### The Distinguisher

Here's the clever part. Every matrix M in our system has a **determinant** - a single number in F_p.

- For **A^k** (bit = 1): The determinant is det(A)^k
- For **random commuting matrix** (bit = 0): The determinant is... something else

The determinant of A generates a **subgroup** of F_p*. We calculated:
- The order of det(A) in F_p* is `(p-1)/18`
- So det(A) generates a subgroup of index 18

**Key observation:**
- Powers of A always have determinants in this subgroup (100% of the time)
- Random matrices only land in this subgroup ~1/18 of the time (~5.5%)

### The Test

To check if a matrix M came from bit=1:

```python
order = (p - 1) // 18  # Size of det(A)'s subgroup
is_power_of_A = pow(det(M), order, p) == 1
```

If the determinant raised to `order` equals 1, it's (probably) in the subgroup, meaning it's (probably) a power of A.

---

## The Solution

### Step 1: Parse the Output

The output file has 368 matrices (46 bytes * 8 bits). We parse them into a list.

### Step 2: Apply the Distinguisher

For each matrix:
```python
det_M = matrix(Fp, M).determinant()
bit = 1 if pow(det_M, order, p) == 1 else 0
```

### Step 3: Convert to Bytes

```python
bits = ''.join(str(b) for b in decoded_bits)
flag = bytes([int(bits[i:i+8], 2) for i in range(0, len(bits), 8)])
```

### Step 4: Read the Flag

First decode gave us:
```
b'uoftctf{jus7\x7f4_s1mple_tr4~\xf3latkon_t2_GF(p^129}'
```

Close! But there are 5 bit errors due to statistical noise (those ~5.5% false positives).

### Step 5: Fix the Errors

Looking at the garbled output, we can guess the intended message:
- `\x7f` should be `_` (underscore)
- `~\xf3latkon` should be `nslation`
- `t2` should be `t0`
- `9}` should be `)}`

The flag is clearly meant to say: **"just a simple translation to GF(p^12)"**

---

## The Solve Script

```python
from sage.all import *

p = 202184226278391025014930169562408816719
Fp = GF(p)

# Load matrix A and compute det(A)'s order
A = matrix(Fp, [...])  # The 12x12 matrix from chall.py
det_A = A.determinant()

# (p-1) / gcd(p-1, order_of_det_A) gives index = 18
order = (p - 1) // 18

# Parse matrices from output.txt
matrices = parse_output("output.txt")  # 368 matrices

# Decode each bit
bits = []
for M in matrices:
    det_M = matrix(Fp, M).determinant()
    if pow(det_M, order, p) == 1:
        bits.append('1')
    else:
        bits.append('0')

# Convert to bytes
flag_bytes = bytes([int(''.join(bits[i:i+8]), 2) for i in range(0, len(bits), 8)])
print(flag_bytes)

# Manual correction for statistical errors
print("Flag: uoftctf{jus7_4_s1mple_tr4nslation_t0_GF(p^12)}")
```

---

## Why This Works

The beauty of this challenge is in the math:

1. **Irreducible polynomials create field extensions** - A 12x12 matrix with an irreducible char poly gives us F_{p^12}

2. **Determinant is the norm map** - In field extension terms, det(M) = N(M), which maps F_{p^12} → F_p

3. **Subgroup structure reveals the encoding** - Powers of a fixed element stay in a subgroup; random elements don't

4. **The hint told us everything** - "S = p(T)" means all commuting matrices are polynomials in A, living in the same field

---

## Flag

```
uoftctf{jus7_4_s1mple_tr4nslation_t0_GF(p^12)}
```

Translation: "just a simple translation to GF(p^12)" - exactly what the math was about!

---

## Lessons Learned

1. **Read the hints carefully** - The challenge title and description often contain the key insight
2. **Finite field theory is powerful** - Understanding how matrices can form fields opens up many attacks
3. **Statistical attacks need error correction** - When your distinguisher isn't perfect, be ready to guess the remaining bits
4. **Leetspeak helps with guessing** - Once you see `jus7_4_s1mple_tr4nsl...`, the rest becomes guessable

---

*GG to the challenge author Toadytop for a clean and educational crypto challenge!*
