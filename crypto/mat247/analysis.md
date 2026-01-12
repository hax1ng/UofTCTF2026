# MAT247 Challenge - Analysis & Triage Report

**Challenge:** MAT247 (Crypto)
**CTF:** UofTCTF 2026
**Status:** 97.5% solved - 5 bit errors remaining
**Last Updated:** Current session

---

## 1. Known Facts and Verified Behaviors

### Challenge Structure
| Property | Value |
|----------|-------|
| Matrix A | 12×12 over F_p |
| Prime p | 202184226278391025014930169562408816719 |
| Output | 368 matrices (46 bytes × 8 bits) |
| Flag format | `uoftctf{...}` (exactly 46 characters) |

### Mathematical Properties (Verified)
```
Characteristic polynomial: Degree 12, IRREDUCIBLE ✓
Field isomorphism: F_p[A] ≅ F_{p^12} ✓
det(A) = 103251417349645333265238337508447900201
Order of det(A) in F_p* = 11232457015466168056385009420133823151
Index (p-1)/order = 18
p-1 factorization: 2 × 3² × 1291 × 26119 × 5641277 × 59049272654440709509447
```

### Encoding Scheme (from chall.py)
```python
# bit = 1: Matrix is a power of A
M = np.linalg.matrix_power(A, random.randrange(p**12 - 1))

# bit = 0: Matrix is random commuting element
M = gen_commuting_matrix(A)  # Implementation unknown
```

### Distinguisher Performance
| Metric | Value |
|--------|-------|
| Test used | det(M)^{order} == 1 |
| Matrices with det in ⟨det(A)⟩ | 204/368 (55.4%) |
| Prefix "uoftctf{" match | **64/64 bits (100%)** |
| Total correct bits | **363/368 (98.6%)** |
| Bit errors | **5** |

---

## 2. Observed Artifacts and Evidence

### Raw Decoded Output
```
b'uoftctf{jus7\x7f4_s1mple_tr4~\xf3latkon_t2_GF(p^129}'
```

### Byte-by-Byte Breakdown
```
Position  Hex   Char   Expected   Status
────────────────────────────────────────
 0-7      ...   uoftctf{          ✓ PERFECT
 8-11     ...   jus7              ✓ PERFECT
 12       0x7f  DEL    '_'        ✗ ERROR
 13-24    ...   4_s1mple_tr4      ✓ PERFECT
 25       0x7e  '~'    'n'        ✗ ERROR
 26       0xf3  'ó'    's'        ✗ ERROR
 27-29    ...   lat               ✓ PERFECT
 30       0x6b  'k'    'i'        ✗ ERROR
 31-43    ...   on_t2_GF(p^12     ✓ PERFECT
 44       0x39  '9'    ')'        ✗ ERROR
 45       0x7d  '}'               ✓ PERFECT
```

### Error Position Analysis
| Bit Position | Byte | Got → Expected | Context |
|--------------|------|----------------|---------|
| 98 | 12 | 0x7f → 0x5f | `jus7` **?** `4` (underscore) |
| 203 | 25 | 0x7e → 0x6e | `tr4` **~** `slat` → `tr4nslat` |
| 208 | 26 | 0xf3 → 0x73 | `tr4~` **ó** `lat` → `tr4nslat` |
| 246 | 30 | 0x6b → 0x69 | `lat` **k** `on` → `lation` |
| 355 | 44 | 0x39 → 0x29 | `p^12` **9** `}` → `p^12)}` |

### Segment Analysis
```
Decoded segments (underscore-separated):
  jus7[7f]4  →  "jus7_4"
  s1mple     →  "s1mple"
  tr4~ólatkon → "tr4nslation"
  t2         →  "t2"
  GF(p^129   →  "GF(p^12)"
```

---

## 3. Techniques Attempted

### ✅ SUCCESSFUL: Determinant Subgroup Membership
```python
# Theory: det(A^k) = det(A)^k always in ⟨det(A)⟩
# Random elements have 1/18 chance of being in subgroup

order = compute_order_of_det_A()  # = (p-1)/18
test = power_mod(det_M, order, p) == 1
# Result: 363/368 correct (98.6%)
```

### ❌ FAILED: Trace Comparison
- **Method:** Check if trace(M) matches trace(A^k) for any k
- **Why failed:** Trace doesn't have subgroup structure; requires exhaustive search
- **Files:** solve18.sage

### ❌ FAILED: Polynomial Coefficient c_0 Analysis
- **Method:** Check if constant coefficient has special properties
- **Why failed:** All matrices have non-zero c_0; no distinguishing pattern
- **Files:** solve19.sage

### ❌ FAILED: Quadratic Residue Test
- **Method:** Check if det(M) is QR/NR in F_p
- **Why failed:** det(A) is NR, so A^k alternates; not enough discrimination
- **Files:** solve24.sage (attempted, killed due to timeout)

### ❌ FAILED: det > p/2 Threshold
- **Method:** Simple threshold test on determinant value
- **Why failed:** No correlation with flag bits
- **Files:** solve20.sage

### ❌ FAILED: Direct Power Matching
- **Method:** Check if M = A^k for small k values
- **Why failed:** k values are random in [0, p^12), far too large to enumerate
- **Files:** solve18.sage

### ❌ FAILED: Alternative Bit Orderings
- **Method:** Try bit reversal, byte reversal, LSB-first encoding
- **Why failed:** Standard MSB-first gives best prefix match
- **Files:** solve23.sage

---

## 4. Invalid Hypotheses and Misdirections

### ❌ "The flag uses tr4nsl4tion (two 4's)"
- **Evidence against:** `tr4nslation` (one 4) has 5 errors; `tr4nsl4tion` (two 4's) has 9 errors
- **Conclusion:** Single-4 variant is correct

### ❌ "The ending t2_GF(p^12) is wrong"
- **Evidence against:** Positions 33-43 decode with **zero errors**; only position 44 has error
- **Conclusion:** Ending is almost certainly correct; error is random false positive

### ❌ "Bit ordering might be wrong"
- **Evidence against:** 64/64 prefix match with standard MSB-first
- **Conclusion:** Encoding is standard

### ❌ "Need different distinguisher"
- **Evidence against:** 98.6% accuracy with subgroup test; remaining errors consistent with 1/18 false positive rate
- **Conclusion:** Distinguisher is correct; errors are statistical noise

### ❌ "Errors indicate systematic problem"
- **Evidence against:** 5 errors scattered across 368 bits; expected ~9 false positives from 1/18 rate on ~164 gen_commuting matrices
- **Conclusion:** Errors are random, not systematic

---

## 5. Remaining Uncertainties

### High Confidence (>95%)
- Flag structure: `uoftctf{jus7_4_s1mple_tr4nslation_t2_GF(p^12)}`
- Distinguisher is correct (det subgroup membership)
- Errors are false positives from gen_commuting accidentally having det in subgroup

### Medium Confidence (70-95%)
- Exact leetspeak pattern (could be minor variations)
- No secondary distinguisher exists

### Low Confidence (<70%)
- Whether gen_commuting_matrix implementation has exploitable structure
- Whether CTF organizers intended a zero-error solution

---

## 6. Flag Candidates (Ranked)

| Rank | Errors | Flag | Notes |
|------|--------|------|-------|
| **1** | **5** | `uoftctf{jus7_4_s1mple_tr4nslation_t2_GF(p^12)}` | Best candidate |
| 2 | 6 | `uoftctf{jus7_4_s1mple_tr4nslation_t0_GF(p^12)}` | t2→t0 |
| 3 | 9 | `uoftctf{jus7_4_s1mple_tr4nsl4tion_t2_GF(p^12)}` | ❌ Rejected by user |
| 4 | 10 | `uoftctf{jus7_4_s1mple_tr4nslation_to_GF(p^12)}` | t2→to |
| 5 | 10 | `uoftctf{jus7_4_s1mple_tr4nsl4tion_t0_GF(p^12)}` | Both changes |

---

## 7. Prioritized Next Steps

### 🔴 Critical (Do First)
1. **Submit** `uoftctf{jus7_4_s1mple_tr4nslation_t2_GF(p^12)}`
2. If wrong, try `uoftctf{jus7_4_s1mple_tr4nslation_t0_GF(p^12)}`

### 🟡 Medium Priority
3. Look for hints in challenge description about intended message
4. Check if CTF has hint system or partial credit
5. Try brute-forcing remaining 5 positions (only 32 combinations)

### 🟢 Low Priority
6. Investigate gen_commuting_matrix implementation details
7. Try combining det test with other invariants
8. Discrete log in F_{p^12} (computationally expensive)

---

## 8. Solver Files Reference

| File | Purpose | Key Finding |
|------|---------|-------------|
| solve13.sage | Core distinguisher | 97.5% accuracy |
| solve15.sage | Error position analysis | Identified 5 error positions |
| solve23.sage | Bit ordering tests | Standard MSB-first confirmed |
| solve25.sage | Brute force 9 positions | Found 128 valid ASCII flags |
| solve26.sage | Plausibility scoring | Ranked candidates |
| solve27.sage | Ending variations | t2 confirmed correct |
| solve28.sage | Alternative themes | All worse than tr4nslation |
| solve29.sage | Brute force 5 positions | Confirmed top candidate |
| solve30.sage | Different messages | All 100+ errors |
| solve31.sage | Ending analysis | Only byte 44 wrong in ending |
| verify.sage | Verification | Confirmed all calculations |

### Running Solvers
```bash
docker run --rm -v /path/to/mat247:/work -w /work sagemath/sagemath sage solver.sage
```

---

## 9. Mathematical Summary

The challenge exploits the isomorphism F_p[A] ≅ F_{p^12}:

1. **For A^k:** The determinant is det(A)^k, which always lies in the cyclic subgroup ⟨det(A)⟩ ⊂ F_p*

2. **For gen_commuting_matrix(A):** The determinant is the norm N(α) for some α ∈ F_{p^12}. This is uniformly random in F_p*, so only 1/18 probability of landing in ⟨det(A)⟩

3. **Distinguisher:** Test if det(M)^{order} ≡ 1 (mod p) where order = |⟨det(A)⟩|

4. **Expected false positive rate:** 1/18 ≈ 5.5% on gen_commuting matrices

5. **Observed:** ~5 errors on ~164 expected gen_commuting = ~3% false positive rate (consistent with theory)

---

*End of Analysis Report*
