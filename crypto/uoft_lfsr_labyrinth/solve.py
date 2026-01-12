#!/usr/bin/env python3
"""
Solve the UofT LFSR Labyrinth challenge using z3.
Recover the 48-bit LFSR state from 80 bits of keystream.
"""

import json
from z3 import *

# Load challenge data
with open('LFSR/challenge.json') as f:
    data = json.load(f)

L = data['L']  # 48
feedback_taps = data['feedback_taps']  # [0, 1, 2, 3, 47]
filter_taps = data['filter_taps']  # [0, 4, 7, 11, 16, 22, 29]
keystream = data['keystream']  # 80 bits
nonce_hex = data['nonce']
ct_hex = data['ct']

# WG-style ANF terms
WG_ANF_TERMS = [
    (1, 2, 3, 4, 5, 6),
    (0, 1, 2, 3, 5),
    (0, 1, 2, 4, 5),
    (0, 1, 3, 4, 5),
    (1, 2, 3, 4, 5),
    (0, 1, 2, 4, 6),
    (0, 2, 3, 4, 6),
    (1, 2, 3, 4, 6),
    (0, 1, 2, 5, 6),
    (0, 2, 3, 5, 6),
    (1, 2, 3, 5, 6),
    (0, 3, 4, 5, 6),
    (1, 3, 4, 5, 6),
    (0, 1, 2, 4),
    (0, 1, 2, 5),
    (1, 2, 3, 5),
    (0, 1, 4, 5),
    (1, 3, 4, 5),
    (2, 3, 4, 5),
    (1, 2, 3, 6),
    (0, 1, 4, 6),
    (1, 2, 4, 6),
    (0, 3, 4, 6),
    (1, 3, 4, 6),
    (1, 2, 5, 6),
    (0, 3, 5, 6),
    (1, 4, 5, 6),
    (2, 4, 5, 6),
    (3, 4, 5, 6),
    (0, 1, 2),
    (0, 1, 4),
    (0, 2, 4),
    (1, 2, 4),
    (0, 1, 5),
    (0, 3, 5),
    (1, 3, 5),
    (2, 3, 5),
    (3, 4, 5),
    (0, 1, 6),
    (0, 3, 6),
    (2, 3, 6),
    (3, 4, 6),
    (0, 5, 6),
    (2, 5, 6),
    (4, 5, 6),
    (2, 3),
    (3, 4),
    (0, 5),
    (3, 5),
    (1, 6),
    (3, 6),
    (4, 6),
    (0,),
    (3,),
    (5,),
    (6,),
]

def eval_anf_z3(bits, terms):
    """Evaluate ANF with z3 BoolRef variables."""
    acc = BoolVal(False)
    for mon in terms:
        prod = BoolVal(True)
        for idx in mon:
            prod = And(prod, bits[idx])
        acc = Xor(acc, prod)
    return acc

# Create z3 solver
solver = Solver()

# Create symbolic state variables for initial state
# state[0] is newest bit
state = [Bool(f's_{i}') for i in range(L)]

# Simulate LFSR and create constraints
current_state = list(state)

for i, expected_output in enumerate(keystream):
    # Get filter tap values
    taps = [current_state[j] for j in filter_taps]

    # Compute output using ANF
    output = eval_anf_z3(taps, WG_ANF_TERMS)

    # Add constraint that output matches expected keystream bit
    if expected_output == 1:
        solver.add(output == True)
    else:
        solver.add(output == False)

    # Clock the LFSR: compute feedback and shift
    fb = BoolVal(False)
    for idx in feedback_taps:
        fb = Xor(fb, current_state[idx])

    # Update state: insert fb at position 0, shift everything right
    current_state = [fb] + current_state[:-1]

print(f"Solving for {L}-bit state from {len(keystream)} keystream bits...")
print(f"Feedback taps: {feedback_taps}")
print(f"Filter taps: {filter_taps}")

result = solver.check()
print(f"Result: {result}")

if result == sat:
    model = solver.model()

    # Extract state bits
    state_bits = []
    for i in range(L):
        val = model.evaluate(state[i])
        state_bits.append(1 if is_true(val) else 0)

    print(f"Recovered state: {state_bits}")
    print(f"State as int: {int(''.join(map(str, state_bits)), 2)}")

    # Verify by generating keystream
    from LFSR.filter_cipher import NLFFilterCipher

    cipher = NLFFilterCipher(feedback_taps, filter_taps, state_bits)
    test_ks = cipher.keystream(len(keystream))

    if test_ks == keystream:
        print("✓ Keystream verification passed!")

        # Decrypt the flag
        from LFSR.crypto import decrypt

        nonce = bytes.fromhex(nonce_hex)
        ct = bytes.fromhex(ct_hex)

        flag = decrypt(nonce, ct, state_bits)
        print(f"Flag: {flag.decode()}")
    else:
        print("✗ Keystream verification failed!")
        print(f"Expected: {keystream[:20]}...")
        print(f"Got:      {test_ks[:20]}...")
else:
    print("No solution found!")
