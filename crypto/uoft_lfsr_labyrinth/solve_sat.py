#!/usr/bin/env python3
"""
Solve the UofT LFSR Labyrinth using CryptoMiniSat/pysat.
Uses Tseitin transformation for efficient CNF encoding.
"""

import json
from pysat.solvers import Glucose3
from pysat.formula import CNF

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
    (1, 2, 3, 4, 5, 6), (0, 1, 2, 3, 5), (0, 1, 2, 4, 5), (0, 1, 3, 4, 5),
    (1, 2, 3, 4, 5), (0, 1, 2, 4, 6), (0, 2, 3, 4, 6), (1, 2, 3, 4, 6),
    (0, 1, 2, 5, 6), (0, 2, 3, 5, 6), (1, 2, 3, 5, 6), (0, 3, 4, 5, 6),
    (1, 3, 4, 5, 6), (0, 1, 2, 4), (0, 1, 2, 5), (1, 2, 3, 5),
    (0, 1, 4, 5), (1, 3, 4, 5), (2, 3, 4, 5), (1, 2, 3, 6),
    (0, 1, 4, 6), (1, 2, 4, 6), (0, 3, 4, 6), (1, 3, 4, 6),
    (1, 2, 5, 6), (0, 3, 5, 6), (1, 4, 5, 6), (2, 4, 5, 6),
    (3, 4, 5, 6), (0, 1, 2), (0, 1, 4), (0, 2, 4),
    (1, 2, 4), (0, 1, 5), (0, 3, 5), (1, 3, 5),
    (2, 3, 5), (3, 4, 5), (0, 1, 6), (0, 3, 6),
    (2, 3, 6), (3, 4, 6), (0, 5, 6), (2, 5, 6),
    (4, 5, 6), (2, 3), (3, 4), (0, 5),
    (3, 5), (1, 6), (3, 6), (4, 6),
    (0,), (3,), (5,), (6,),
]

class SATEncoder:
    def __init__(self):
        self.next_var = 1
        self.clauses = []
        self.var_map = {}  # (type, args) -> var_id

    def new_var(self):
        v = self.next_var
        self.next_var += 1
        return v

    def get_state_var(self, i, t):
        """Get variable for state bit i at time t"""
        key = ('state', i, t)
        if key not in self.var_map:
            self.var_map[key] = self.new_var()
        return self.var_map[key]

    def add_xor(self, inputs, output):
        """Add CNF clauses for output = XOR(inputs) using Tseitin"""
        n = len(inputs)
        if n == 0:
            # output = 0
            self.clauses.append([-output])
            return
        if n == 1:
            # output = inputs[0]
            self.clauses.append([-output, inputs[0]])
            self.clauses.append([output, -inputs[0]])
            return
        if n == 2:
            a, b = inputs
            # output = a XOR b
            self.clauses.append([-output, -a, -b])
            self.clauses.append([-output, a, b])
            self.clauses.append([output, -a, b])
            self.clauses.append([output, a, -b])
            return

        # For n > 2, chain XORs
        temp = self.new_var()
        self.add_xor(inputs[:2], temp)
        self.add_xor([temp] + inputs[2:], output)

    def add_and(self, inputs, output):
        """Add CNF clauses for output = AND(inputs)"""
        # output => each input
        for inp in inputs:
            self.clauses.append([-output, inp])
        # all inputs => output
        self.clauses.append([output] + [-inp for inp in inputs])

    def add_constant(self, var, value):
        """Force var = value"""
        if value:
            self.clauses.append([var])
        else:
            self.clauses.append([-var])

# Create encoder
enc = SATEncoder()

# Create state variables for all needed time steps
# We need state at t=0,1,...,79 (80 clock cycles)
# At each time t, we access positions 0,4,7,11,16,22,29 before clocking

# But the state evolves - we can express state[i][t] in terms of initial state
# For simplicity, let's just track all state variables symbolically

# Initial state variables (at t=0): s_0, s_1, ..., s_47
# These are the unknowns we want to find

# Simulate LFSR and build constraints
print(f"Building SAT instance...")
print(f"L={L}, {len(keystream)} keystream bits, {len(WG_ANF_TERMS)} ANF terms")

# At time 0, state is [s0, s1, ..., s47]
# Create initial state vars
for i in range(L):
    enc.get_state_var(i, 0)

for t in range(len(keystream)):
    # Get filter tap values at time t
    tap_vars = [enc.get_state_var(j, t) for j in filter_taps]

    # Compute ANF output
    # output = XOR of all monomial products
    monomial_vars = []
    for mon in WG_ANF_TERMS:
        if len(mon) == 1:
            # Just the single variable
            monomial_vars.append(tap_vars[mon[0]])
        else:
            # AND of multiple variables
            and_var = enc.new_var()
            enc.add_and([tap_vars[idx] for idx in mon], and_var)
            monomial_vars.append(and_var)

    # XOR all monomials
    output_var = enc.new_var()
    enc.add_xor(monomial_vars, output_var)

    # Constrain output to match keystream
    enc.add_constant(output_var, keystream[t])

    # Clock LFSR: compute feedback and create next state
    if t < len(keystream) - 1:
        # Compute feedback = XOR of feedback tap positions
        fb_inputs = [enc.get_state_var(idx, t) for idx in feedback_taps]
        fb_var = enc.new_var()
        enc.add_xor(fb_inputs, fb_var)

        # Next state: state[0][t+1] = fb, state[i][t+1] = state[i-1][t] for i>0
        # Create variables for next state
        enc.var_map[('state', 0, t+1)] = fb_var
        for i in range(1, L):
            enc.var_map[('state', i, t+1)] = enc.get_state_var(i-1, t)

print(f"Variables: {enc.next_var - 1}")
print(f"Clauses: {len(enc.clauses)}")

# Solve
print("Solving...")
solver = Glucose3()
for clause in enc.clauses:
    solver.add_clause(clause)

if solver.solve():
    print("SAT! Solution found.")
    model = solver.get_model()
    model_set = set(model)

    # Extract initial state
    state_bits = []
    for i in range(L):
        var = enc.get_state_var(i, 0)
        if var in model_set:
            state_bits.append(1)
        else:
            state_bits.append(0)

    print(f"Recovered state: {state_bits}")

    # Verify
    from LFSR.filter_cipher import NLFFilterCipher
    cipher = NLFFilterCipher(feedback_taps, filter_taps, state_bits)
    test_ks = cipher.keystream(len(keystream))

    if test_ks == keystream:
        print("✓ Keystream verification passed!")

        # Decrypt
        from LFSR.crypto import decrypt
        nonce = bytes.fromhex(nonce_hex)
        ct = bytes.fromhex(ct_hex)
        flag = decrypt(nonce, ct, state_bits)
        print(f"Flag: {flag.decode()}")
    else:
        print("✗ Verification failed!")
        # Debug: check first few bits
        for i in range(min(10, len(keystream))):
            print(f"  t={i}: expected={keystream[i]}, got={test_ks[i]}")
else:
    print("UNSAT! No solution.")

solver.delete()
