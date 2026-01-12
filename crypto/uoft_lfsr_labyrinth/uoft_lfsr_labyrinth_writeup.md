# UofT LFSR Labyrinth Writeup

**Category:** Crypto
**Points:** 500
**Flag:** `uoftctf{l33ky_lfsr_w17h_n0n_l1n34r_fl4v0rrrr}`

## TL;DR

We're given a stream cipher that uses an LFSR (shift register) with a fancy nonlinear filter. They gave us 80 bits of output and an encrypted flag. We throw the whole thing into a SAT solver, recover the secret 48-bit state, and decrypt the flag.

## What's Going On Here?

### The Setup

When we unzip the challenge, we get three files:
- `filter_cipher.py` - The encryption scheme
- `crypto.py` - How the flag gets encrypted
- `challenge.json` - The actual challenge data (keystream bits, encrypted flag, etc.)

### Understanding the Cipher (ELI5 Version)

Imagine you have a row of 48 light switches. Each switch is either ON (1) or OFF (0). This is our "state."

Every clock tick:
1. We look at 7 specific switches (at positions 0, 4, 7, 11, 16, 22, 29)
2. We run those 7 values through a crazy math blender (the "WG filter")
3. The blender spits out a single bit - this is our keystream output
4. All switches shift right by one position
5. The leftmost switch gets set based on XORing a few specific positions together

The flag was encrypted using ChaCha20-Poly1305, with the encryption key derived from those 48 secret switch positions. If we can figure out the original switch positions, we can decrypt the flag.

### The "WG Filter" - Why This is Tricky

The filter isn't just a simple XOR of the 7 tap bits. It's a gnarly nonlinear function defined by 56 different terms in something called "Algebraic Normal Form" (ANF). Terms like:

- `x1 AND x2 AND x3 AND x4 AND x5 AND x6` (all 6 variables multiplied together)
- `x0 AND x1 AND x2 AND x3 AND x5`
- ... and 54 more terms

All these products get XORed together to produce one output bit. This nonlinearity is supposed to make the cipher resistant to simple attacks.

### What We're Given

From `challenge.json`:
- **L = 48** - The state is 48 bits
- **feedback_taps = [0, 1, 2, 3, 47]** - Which positions get XORed for feedback
- **filter_taps = [0, 4, 7, 11, 16, 22, 29]** - Which positions feed into the filter
- **keystream** - 80 bits of output from the cipher
- **nonce + ct** - The encrypted flag

## The Attack

### Why SAT Solvers Are Magic

Here's the key insight: even though the filter is nonlinear, it's still just Boolean logic. AND gates, XOR gates, that's it. And there's an entire field of computer science dedicated to solving Boolean satisfiability problems - SAT solvers.

A SAT solver takes a bunch of Boolean constraints like "if A is true and B is false, then C must be true" and finds values for all the variables that make everything work out.

### Converting the Problem

We need to express our cipher as SAT constraints:

1. **Create 48 unknown variables** for the initial state bits
2. **For each of the 80 keystream bits:**
   - Figure out which state bits are at the 7 tap positions (this changes as the LFSR shifts)
   - Build the filter function using AND/XOR gates
   - Add a constraint that the output must equal the known keystream bit
   - Simulate the LFSR shift for the next round

The tricky part is the Tseitin transformation - converting all those nested ANDs and XORs into CNF (Conjunctive Normal Form), which is what SAT solvers actually eat.

### The Code

```python
# The core idea (simplified)
for t in range(80):
    # Get the 7 tap values at time t
    tap_vars = [state_var_at_time(j, t) for j in filter_taps]

    # Build the filter output (56 ANF terms, all XORed together)
    monomial_vars = []
    for term in WG_ANF_TERMS:
        if len(term) == 1:
            monomial_vars.append(tap_vars[term[0]])
        else:
            # AND gate for multi-variable terms
            and_result = new_variable()
            add_and_constraint(tap_vars for each index in term, and_result)
            monomial_vars.append(and_result)

    # XOR all monomials together
    output = new_variable()
    add_xor_constraint(monomial_vars, output)

    # Constrain output to match known keystream
    add_constraint(output == keystream[t])

    # Simulate LFSR shift for next iteration
    ...
```

### Running the Solver

```
$ python solve_sat.py
Building SAT instance...
L=48, 80 keystream bits, 56 ANF terms
Variables: 8924
Clauses: 38464
Solving...
SAT! Solution found.
Recovered state: [0, 0, 1, 0, 0, 1, 0, 1, ...]
✓ Keystream verification passed!
Flag: uoftctf{l33ky_lfsr_w17h_n0n_l1n34r_fl4v0rrrr}
```

The solver crunches through ~9000 variables and ~38000 clauses in under a second. Modern SAT solvers are insanely optimized.

## Why Did This Work?

The cipher has 48 bits of state, which means 2^48 ≈ 281 trillion possible states. Way too many to brute force.

But SAT solvers don't brute force. They use clever techniques like:
- **Unit propagation** - If a clause has only one unset variable, that variable's value is forced
- **Conflict-driven clause learning (CDCL)** - When hitting a dead end, learn a new clause that prevents similar mistakes
- **Boolean constraint propagation** - Efficiently track implications

With 80 output bits constraining a 48-bit state, there's actually a lot of redundancy. The SAT solver exploits this structure to find the solution without exploring the full search space.

## Key Takeaways

1. **Nonlinear doesn't mean unbreakable** - The filter was designed to resist linear cryptanalysis, but SAT solvers don't care about linearity
2. **80 bits of known plaintext is plenty** - We only needed about 1.7x the state size in output bits
3. **SAT solvers are a crypto CTF player's best friend** - When in doubt, throw it at a SAT solver

## Files

- [solve_sat.py](solve_sat.py) - The solution script

## Tools Used

- Python 3
- python-sat (Glucose3 solver)
- cryptography library (for ChaCha20-Poly1305 decryption)
