# Guess The Number - Writeup

**Category:** Misc
**Points:** 500
**Solves:** 0
**Author:** White

## TL;DR

The challenge gives you 50 yes/no questions to guess a 100-bit number. That's mathematically impossible... unless you cheat by measuring how long each response takes. We extract 50 bits from the yes/no answers and 50 bits from timing, giving us all 100 bits we need.

**Flag:** `uoftctf{h0w_did_y0u_gu3ss_7h3_numb3r}`

---

## The Challenge

We're given a Python server that:
1. Generates a random number `x` between 0 and 2^100 (that's a number with about 30 digits!)
2. Lets us ask 50 "questions" using a custom expression language
3. Answers "Yes!" or "No!" based on whether our expression evaluates to true
4. We then have to guess the exact number

Here's the key part of the server code:

```python
MAX_NUM = 1<<100  # 2^100, a HUGE number
QUOTA = 50        # Only 50 questions allowed

x = random.randint(0, MAX_NUM)
for i in range(QUOTA):
    expression = literal_eval(input("Input your expression: "))
    if bool(evaluate(expression, x)):
        print("Yes!")
    else:
        print("No!")

guess = int(input("Guess the number: "))
if guess == x:
    print("Here is the flag!")
```

The expression evaluator lets us do math operations like `+`, `-`, `*`, `/`, `%`, `**` (exponentiation), and comparisons like `>`, `<`, `>=`, `<=`.

## Why This Seems Impossible

Let's do some quick math:

- The secret number has **100 bits** of information (it's between 0 and 2^100)
- We only get **50 questions** with yes/no answers
- Each yes/no answer gives us **1 bit** of information
- 50 questions × 1 bit = **50 bits** of information

We need 100 bits but can only get 50. That's like trying to guess a 10-digit phone number when someone will only answer 5 yes/no questions. Mathematically impossible!

...or is it?

## The Trick: Timing Side-Channel

Here's the sneaky part. The server doesn't just give us yes/no answers - it also *takes time* to respond. And we can control how long it takes!

The expression language includes the `**` (power) operator. Computing something like `2 ** 20000000` (2 to the power of 20 million) takes about 2 seconds. But `2 ** 0` is instant.

So if we can make the computation time depend on a bit of `x`, we can "read" that bit by measuring how long the server takes to respond!

**This gives us a second channel of information:**
- Yes/No response → 1 bit
- Response timing → 1 bit
- Total: **2 bits per question!**

50 questions × 2 bits = 100 bits. Exactly what we need!

## The Exploit

We craft each query to encode TWO bits:

1. **Lower bit (from Yes/No):** We directly compute `(x // 2^i) % 2` which extracts bit `i` of `x`. This is 0 or 1, which becomes No or Yes.

2. **Upper bit (from timing):** We compute `2 ** (bit_value * 20000000)`. If the bit is 0, this is `2^0 = 1` (instant). If the bit is 1, this is `2^20000000` (takes ~2 seconds).

We combine them with multiplication:
```python
((x // 2^i) % 2) * 2^(((x // 2^(i+50)) % 2) * 20000000)
```

This clever expression:
- Returns 0 (No) if bit `i` is 0, or non-zero (Yes) if bit `i` is 1
- Takes ~2 seconds if bit `i+50` is 1, or is instant if bit `i+50` is 0

## Running the Exploit

```
[*] Running 50 queries to extract all 100 bits...
[ 1/50] time=1.547s -> lower[ 0]=0, upper[50]=1
[ 2/50] time=0.029s -> lower[ 1]=0, upper[51]=0
[ 3/50] time=1.903s -> lower[ 2]=1, upper[52]=1
[ 4/50] time=2.255s -> lower[ 3]=1, upper[53]=1
...
[50/50] time=0.026s -> lower[49]=0, upper[99]=0

[*] Lower 50 bits: 40922678684172
[*] Upper 50 bits: 4587562511469
[*] Final guess: 5165136204297702218256738828
[*] Result: Yay you won! Here is the flag:
[+] Flag: uoftctf{h0w_did_y0u_gu3ss_7h3_numb3r}
```

You can clearly see the timing difference:
- Fast responses (~0.03s) = upper bit is 0
- Slow responses (~2s) = upper bit is 1

## The Solution Script

```python
#!/usr/bin/env python3
from pwn import *
import time

SCALE = 20000000  # Makes timing difference obvious (~2s vs instant)

def make_op(op, arg1, arg2=None):
    if arg2 is None:
        return {'op': op, 'arg1': arg1}
    return {'op': op, 'arg1': arg1, 'arg2': arg2}

def make_bit_extract(bit_position):
    """(x // 2^bit) % 2 - extracts a single bit"""
    if bit_position == 0:
        return make_op('%', 'x', 2)
    return make_op('%', make_op('/', 'x', 2**bit_position), 2)

def make_query(lower_bit, upper_bit, scale):
    """Craft query that encodes two bits - one in yes/no, one in timing"""
    lower_extract = make_bit_extract(lower_bit)
    upper_extract = make_bit_extract(upper_bit)
    timing_expr = make_op('**', 2, make_op('*', upper_extract, scale))
    return make_op('*', lower_extract, timing_expr)

def main():
    io = remote('35.231.13.90', 5000)

    lower_bits = []
    upper_bits = []

    for i in range(50):
        expr = make_query(i, i + 50, SCALE)

        io.recvuntil(b'): ')
        start = time.time()
        io.sendline(repr(expr).encode())
        response = io.recvline().decode().strip()
        elapsed = time.time() - start

        # Yes/No tells us the lower bit
        lower_bits.append(1 if response == "Yes!" else 0)
        # Timing tells us the upper bit (slow = 1, fast = 0)
        upper_bits.append(1 if elapsed > 0.5 else 0)

    # Reconstruct the number
    lower_value = sum(bit * (2**i) for i, bit in enumerate(lower_bits))
    upper_value = sum(bit * (2**i) for i, bit in enumerate(upper_bits))
    guess = lower_value + (upper_value << 50)

    io.recvuntil(b'Guess the number: ')
    io.sendline(str(guess).encode())
    print(io.recvall().decode())

if __name__ == "__main__":
    main()
```

## Key Takeaways

1. **Side-channels are powerful.** Even when the "official" output is limited, there might be other ways to leak information (timing, power consumption, cache behavior, etc.)

2. **Timing attacks are real.** This isn't just a CTF trick - timing side-channels have been used to break real cryptographic systems (see: Spectre, Meltdown, timing attacks on RSA).

3. **Think about information theory.** When a challenge seems "impossible," count the bits. If you need more information than the obvious channel provides, look for hidden channels.

4. **Expensive operations are your friend.** Exponentiation with huge exponents creates measurable delays that survive network latency.

## Flag

```
uoftctf{h0w_did_y0u_gu3ss_7h3_numb3r}
```

The flag text says it all - "how did you guess the number?" Well, we didn't guess. We measured. 😎
