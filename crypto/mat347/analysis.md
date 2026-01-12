# MAT347 CTF Challenge Analysis Report

**Challenge**: MAT347 (UofTCTF 2026)
**Category**: Cryptography
**Flag Format**: `uotctf{printable_string_here}`
**Server**: `nc 104.196.21.25 5000`
**Last Updated**: 2026-01-10

---

## Executive Summary

This challenge involves a **buggy ECDSA implementation** on the NIST P-256 curve. The bug is in the signature formula where parentheses are misplaced. Despite extensive algebraic analysis and brute-force attempts, the private key has not been recovered. All algebraic approaches reduce to ECDLP on P-256, which is computationally infeasible.

---

## 1. Known Facts and Verified Behaviors

### 1.1 The Bug
```
Standard ECDSA:  s = k^(-1) * (z + x*r) mod n
Buggy ECDSA:     s = k^(-1) * z + x*r mod n
```

**Verified algebraically**: This leads to `k*(s - x*r) = z`, giving `k = z/(s - x*r)`.

### 1.2 Curve Parameters (P-256)
| Parameter | Value |
|-----------|-------|
| p | `0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff` |
| n | `0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551` |
| Bits | 256 |

### 1.3 RNG Structure
```python
class RNG:
    def __init__(self):
        self.cnt = bytes_to_long(os.urandom(32))  # Random 256-bit counter
        self.mod = 2**256

    def next(self, m):
        res = h(str(self.cnt))  # k = SHA256(str(counter))
        a = 0 if m is None else h(m)
        self.cnt = (self.cnt + 1 + a) % self.mod
        return res
```

**Key observations**:
- Counter initialized with cryptographically random 256-bit value
- For signing with message "a": increment = `c = 1 + SHA256("a")` ≈ 9.16 × 10^76
- For exchange (m=None): increment = 1
- Nonces are `k_i = SHA256(str(cnt + i*c))`

### 1.4 Collected Data
- **Public key Q**: `(Qx, Qy)` on P-256
- **50 signatures** with message "a": `[(r_0, s_0), (r_1, s_1), ...]`
- **Ciphertext**: AES-CBC encrypted flag
- **z = SHA256("a")**: `91634880152443617534842621287039938041581081254914058002978601050179556493499`
- **c = 1 + SHA256("a")**: `91634880152443617534842621287039938041581081254914058002978601050179556493500`

### 1.5 Exchange Encryption
```python
key = (k_exchange * Q).x % 2^128
iv  = (k_exchange * Q).x >> 128
ciphertext = AES_CBC(flag, key, iv)
```

### 1.6 The Hint
> "Groups, Rings, and Fields. But only groups (and modules!)"

**MAT347** is University of Toronto's undergraduate abstract algebra course covering groups, rings, fields, and modules.

---

## 2. Observed Artifacts and Evidence

### 2.1 Algebraic Relationships Derived

**From buggy formula**:
```
x = (s_i*k_i - z) / (r_i*k_i) mod n
```

**For two signatures**:
```
k_0/k_1 = (s_1 - x*r_1) / (s_0 - x*r_0)  [Möbius transformation in x]
```

**EC constraint**:
```
t * P_0 = P_1  where P_i = s_i*G - r_i*Q, t = k_0/k_1
```

**Verified identity** (signatures 0, 1, 2):
```
A*P_{i+2} + B*P_{i+1} + D*P_i = O  [holds for all i]
```
This is a 3-term recurrence but provides no new information (it's an identity).

### 2.2 Key Points Computed

| Point | Description |
|-------|-------------|
| `P_i = s_i*G - r_i*Q` | Equals `(z/k_i)*G` for correct x |
| `B_i = (s_i*R_i - z*G)/r_i` | Should equal `k_i*Q` for correct R sign |
| `z*G` | Fixed point from message hash |

### 2.3 Verification Attempt Results

**Checking `s*R - z*G = r*Q`**: Neither sign of R satisfies this for any signature.
- This equation was **incorrectly derived**
- Correct equation: `s*R - z*G = (x*r*k)*G ≠ r*Q` in general

**Checking special x values**:
| Test | Result |
|------|--------|
| x = z | False |
| x = c | False |
| x = n-z | False |
| x = n-c | False |
| x = z*c mod n | False |
| x = z/c mod n | False |
| x = c/z mod n | False |

**Checking x = k_0 (quadratic)**:
- Discriminant `s_0^2 - 4*r_0*z` is NOT a square mod n
- x ≠ k_0

---

## 3. Techniques Attempted and Why They Failed

### 3.1 Brute Force Counter Search

| Script | Range Searched | Result |
|--------|----------------|--------|
| `fast_search.py` | 0 - 100M | Not found (timeout) |
| `parallel_search.py` | 0 - 500M | Not found (timeout) |
| `smart_search.py` | Special values + ranges | Not found |
| `wrap_search.py` | Wraparound values | Not found |
| `fast_brute.py` (gmpy2) | 0 - 1B | Not found (timeout) |

**Why it failed**: Counter is random 256-bit. Search space is 2^256 ≈ 10^77.

### 3.2 Algebraic Elimination

**Approach**: Set up polynomial system from multiple signatures.

**Result**: All approaches reduce to ECDLP. The signature equations are **identities** that are automatically satisfied for any valid (x, k_0, k_1, ...) tuple.

**Specific finding**: From 3 signatures, we get 3 bilinear equations in k_0, k_1, k_2. But the 3rd equation is a linear combination of the first 2 (verified algebraically).

### 3.3 Ratio Search (t = k_0/k_1)

| Search Type | Range | Result |
|-------------|-------|--------|
| Small positive t | 1 - 100,000 | Not found |
| Small negative t | n-1 to n-100,000 | Not found |
| Small rational t = a/b | a,b ∈ [1,200] | Not found |

**Why it failed**: t = k_0/k_1 = SHA256(...)/SHA256(...) is essentially random.

### 3.4 Lattice/HNP Approaches

**Standard HNP setup**: Requires biased nonces (known MSBs/LSBs).

**Our situation**: Nonces are full 256-bit SHA256 outputs with no bias.

**Attempted reformulation**:
```
y_i = 1/k_i = (s_i - x*r_i)/z = s_i/z - (r_i/z)*x
```
This is linear in x, but y_i values have no "shortness" property exploitable by lattices.

### 3.5 EC Point Verification

**Approach**: For candidate cnt, verify `k_i*G` has x-coordinate `r_i`.

**Result**: Requires O(1) EC multiplications per candidate. Too slow for 2^256 candidates.

---

## 4. Invalid Hypotheses and Misdirections

### 4.1 ❌ "Small counter will be found by brute force"
Counter is random 256-bit. Even 1 billion checks (10^9) covers only 10^-68 of the space.

### 4.2 ❌ "Signature equations give overdetermined system in x"
The equations are NOT independent. Additional signatures provide no new constraints beyond ECDLP.

### 4.3 ❌ "s*R - z*G = r*Q verification"
This equation is **incorrect**. The correct form is `s*R - z*G = (x*r*k)*G`, which involves the unknown k.

### 4.4 ❌ "Consecutive k values have arithmetic relationship"
SHA256 destroys any arithmetic structure. k_0 and k_1 are cryptographically independent.

### 4.5 ❌ "Private key x might be special (small, related to z or c)"
Tested many special values; none work.

### 4.6 ❌ "Wraparound creates small effective counters"
Searched for cnt where (cnt + i*c) mod 2^256 is small. Not found in reasonable ranges.

---

## 5. Remaining Uncertainties

### 5.1 The "Modules" Hint
- **Z-modules (lattices)**: Standard interpretation, but no lattice structure found
- **Python modules**: Could refer to code/import structure?
- **Module theory**: Generalization of vector spaces - unclear how it applies
- **MAT347 course content**: May have specific technique taught in course

### 5.2 Unexplored Attack Vectors

1. **Multi-message signatures**: We only used message "a". Different messages create different c values.

2. **Exchange-first strategy**: Exchange uses increment +1 (not +c). Relationship between k_exchange and k_0 might help.

3. **Multiple exchanges**: Collecting multiple ciphertexts of same plaintext with consecutive k values.

4. **Weak RNG in container**: os.urandom might be predictable in specific Docker setup?

5. **Side-channel in str()**: Python's string representation of large numbers - any exploitable property?

### 5.3 Data Validity
- Signatures verified to parse correctly
- Public key Q is on the curve
- Not independently verified that signatures satisfy the BUGGY formula (vs standard)

---

## 6. Prioritized Next Steps

### Priority 1: Verify Attack Assumptions
- [ ] Confirm signatures satisfy buggy formula (not standard ECDSA)
- [ ] Test with known x: generate test signatures and verify recovery works
- [ ] Check if there's a relationship between Qx, Qy and signature values

### Priority 2: Alternative Data Collection
- [ ] Collect data with exchange FIRST, then signs (different cnt relationship)
- [ ] Try signatures with different messages to create different c values
- [ ] Collect multiple exchange ciphertexts

### Priority 3: Research MAT347
- [ ] Find MAT347 course materials/notes from UofT
- [ ] Look for specific "module" techniques in abstract algebra for crypto
- [ ] Search for similar CTF challenges with "modules" hint

### Priority 4: Implementation Details
- [ ] Check if Python's `str()` on large integers has exploitable properties
- [ ] Investigate Docker's os.urandom behavior
- [ ] Look for integer overflow or edge cases in the challenge code

### Priority 5: Extended Search
- [ ] Search cnt around specific values: 2^128, 2^192, n, p
- [ ] Search for cnt where multiple (cnt + i*c) values are small
- [ ] GPU-accelerated brute force if available

---

## 7. Files Created

| File | Purpose |
|------|---------|
| `data.py` | Collected signatures and parameters |
| `chall.py` | Original challenge code |
| `fast_search.py` | Single-threaded counter search |
| `parallel_search.py` | Multi-process counter search |
| `smart_search.py` | Special value search |
| `wrap_search.py` | Wraparound counter search |
| `fast_brute.py` | gmpy2-optimized search |
| `search_ratio.sage` | Search for small t = k_0/k_1 |
| `verify_signs.sage` | R sign verification |
| `lattice_structure.sage` | Lattice analysis |
| `algebraic_solve.sage` | Algebraic approach |
| `sign_propagation_solve.sage` | Möbius transformation analysis |
| `check_x_eq_k.sage` | Test x = k_i hypothesis |

---

## 8. Key Formulas Reference

**Buggy ECDSA**:
```
s = k^(-1)*z + x*r  (mod n)
```

**Derived relationships**:
```
k = z/(s - x*r)                    # Nonce from signature
x = (s*k - z)/(r*k)                # Private key from nonce
t = k_i/k_{i+1} = (s_{i+1} - x*r_{i+1})/(s_i - x*r_i)  # Ratio (Möbius)
```

**Counter progression** (signing message "a"):
```
k_0 = SHA256(str(cnt_0))
k_1 = SHA256(str(cnt_0 + c))       where c = 1 + SHA256("a")
k_i = SHA256(str(cnt_0 + i*c))
```

---

## 9. Conclusion

After extensive analysis, the challenge remains unsolved. The algebraic structure of the buggy ECDSA, while different from standard ECDSA, still reduces to ECDLP when the nonces are cryptographically random. The "modules" hint has not been successfully interpreted to yield an attack.

The most promising unexplored directions are:
1. Understanding what "modules" specifically refers to in this context
2. Alternative data collection strategies
3. Finding hidden structure in the challenge setup

---

*This is a living document. Update as new findings emerge.*

---

## 10. Latest Session Analysis (2026-01-10)

### Approaches Tried (Additional)

1. **Small Linear Relation Search**: Searched for small (a, b) where a*P_0 + b*P_1 = O or a*P_0 + b*P_1 = Z. No relations found in range [-1000, 1000].

2. **Counter Wraparound**: Tested if cnt_0 creates known k values through modular wraparound. No match found.

3. **Fresh Server Data**: Connected to live server, collected signatures with different message strategies. Same result - no simple structure.

4. **Module-Based Approach**: Attempted to view signatures as elements of Z_n^2 module and find kernel elements. No success.

### "Modules" Hint Interpretations Not Yet Fully Explored

1. **Lattice over Z**: The signature vectors (r_i, s_i) might form a lattice where LLL could find short vectors corresponding to small nonce ratios.

2. **Module over Polynomial Ring**: The RNG structure k_i = h(str(cnt_0 + i*c)) might create polynomial relationships in some quotient ring.

3. **Tensor Product Structure**: MAT347 covers tensor products - maybe the attack involves tensor decomposition of the signature data.

4. **Finitely Generated Module**: The submodule generated by P_i points might have torsion or other structure exploitable without ECDLP.

### Technical Barrier

All algebraic approaches reduce to either:
- ECDLP (finding k from r = (k*G).x)
- Hash preimage (finding cnt from k = SHA256(str(cnt)))

Both are computationally infeasible without additional structure.

### Conclusion

The challenge remains unsolved. The intended attack likely exploits a mathematical property that:
1. Doesn't require solving ECDLP directly
2. Uses the specific structure of the buggy ECDSA formula
3. Relates to "modules" in a way not yet discovered

The 0 solve count suggests this is an extremely difficult challenge, possibly requiring deep abstract algebra knowledge from MAT347 curriculum.
