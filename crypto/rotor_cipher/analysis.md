# Rotor Cipher Challenge - Analysis Report

**Challenge**: UofTCTF2026 - Rotor Cipher
**Category**: Crypto
**Points**: 357 (originally 500)
**Solves**: 7
**Status**: In Progress

---

## 1. Challenge Overview

Recover the wiring of an Enigma-like rotor cipher. The cipher has:
- **3 rotors**: X, Y, Z (each a permutation of 26 letters)
- **1 reflector**: 13 swap pairs, no fixed points (involution)
- **Plugboard**: 6 swap pairs per day (known from log)
- **Notch mechanism**: Odometer-style stepping

**Flag format**: `uoftctf{RX_RY_RZ_RefPairs}`

---

## 2. Known Facts (Verified)

### 2.1 Cipher Structure
| Component | Description | Status |
|-----------|-------------|--------|
| Rotors | 3 permutations (X, Y, Z), each 26 letters | Unknown |
| Reflector | 13 pairs, no fixed points, involution | Unknown |
| Z Notch | Position C (index 2) | **VERIFIED** |
| X Notch | Unknown | Need to find |
| Y Notch | Unknown | Need to find |

### 2.2 Encryption Formula
```
M = R0^(-1) @ R1^(-1) @ R2^(-1) @ Ref @ R2 @ R1 @ R0
```
Where R0, R1, R2 are rotors in the day's order (e.g., XYZ, YZX, etc.)

### 2.3 Rotor Permutation at Position p
```python
X_p[i] = (X_base[(i + p) % 26] - p) % 26
```
Equivalently: `X_p = T^(-p) @ X_base @ T^p` where T is cyclic shift

### 2.4 Stepping Mechanism
```python
# Before each character:
x_was_at_notch = (x_pos == x_notch)
x_pos = (x_pos + 1) % 26
if x_was_at_notch:
    y_was_at_notch = (y_pos == y_notch)
    y_pos = (y_pos + 1) % 26
    if y_was_at_notch:
        z_pos = (z_pos + 1) % 26
```

---

## 3. Available Data

### 3.1 Sample Data
```
Plaintext:  THEQUICKBROWNFOXJUMPSOVERTHELAZYDOG (35 chars)
Ciphertext: ZRMQPAFSYCICFLJSGQPPRAFRTEUEOCXDWVQ
Plugboard:  B↔P, C↔D, F↔W, N↔X, S↔V, U↔Y
Setting:    X@O, Y@J, Z@B
Order:      XYZ
```

### 3.2 Log Data
- **10 days** of messages
- **100 messages per day**, 6 characters each
- **6000 total characters** of known plaintext-ciphertext
- After processing: **56 complete permutations** across 10 groups

### 3.3 Complete Permutation Groups
| Order | (r1, r2) | Count | First Rotor |
|-------|----------|-------|-------------|
| XYZ | (Q, B) | 5 | X |
| XZY | (D, V) | 5 | X |
| XZY | (X, K) | 6 | X |
| YZX | (D, Q) | 6 | Y |
| YZX | (L, A) | 6 | Y |
| YZX | (Y, E) | 6 | Y |
| ZXY | (R, T) | 5 | Z |
| ZXY | (S, G) | 5 | Z |
| ZYX | (D, L) | 6 | Z |
| ZYX | (G, D) | 6 | Z |

---

## 4. Key Discoveries

### 4.1 Z Notch at Position C ✓
**Evidence**: Day 4 used ZYX order with Z starting at Y. Messages showed:
- Positions where Z had not yet passed C: consistent Inner
- Positions where Z passed C (at position D onwards): 26 errors

**Verification**: Excluding Z-corrupted data from Z-first groups eliminates inconsistencies.

### 4.2 Sample Covers All 26 X Positions
The sample (35 chars) with X starting at O covers positions:
- P, Q, R, ..., Z, A, B, ..., O (full alphabet)
- Plus positions P through W repeated (chars 26-34)

### 4.3 X Notch Affects Sample Structure
Depending on X notch position, Y steps at different points:
- X notch at O: Y steps immediately (before char 0), then again before char 26
- X notch at N: Y steps before char 25 only
- X notch at P-W: Y steps 2-3 times during sample

---

## 5. Techniques Attempted

### 5.1 Group Consistency Search ❌
**Approach**: Find rotor R such that `R(p1) @ M1 @ R(p1)^(-1) = R(p2) @ M2 @ R(p2)^(-1)` for all permutations in a group.

**Results**:
- Y-first groups: Found RY with "0 errors" → `EWJPHLXIGCNAZOMDRKFUYSVQTB`
- Z-first groups: Found RZ with "0 errors" → `TZEOYSWVHLRAGMUDIJCPKBNXQF`
- X-first groups: Best found had 71+ errors

**Why it failed**: Group consistency has **multiple solutions**. The constraint is necessary but not sufficient. The "0 error" rotors don't produce correct sample ciphertext.

### 5.2 Random Search with Sample Scoring ❌
**Approach**: Hill-climbing on (RX, RY, RZ, Ref) to maximize sample matches.

**Results**: Gets stuck at 6-16/35 matches. Local minima problem.

**Why it failed**: Search space is (26!)^3 × (reflector combinations) ≈ 10^80. Random search cannot explore effectively.

### 5.3 Simulated Annealing ❌
**Approach**: SA with temperature schedule, mutating rotors and reflector.

**Results**: Similar to hill-climbing, stuck at 12-16/35 matches.

**Why it failed**: Same fundamental issue - search space too large.

### 5.4 Cross-Group Constraint Search ❌
**Approach**: Search for (RX, RY, RZ, Ref) that satisfies all group constraints simultaneously.

**Results**: 314+ errors, only 2/35 sample matches.

**Why it failed**: The combined constraint space is still too large for random search.

### 5.5 Derived Reflector Approach ❌
**Approach**: Given M and guessed (RX, RY, RZ), derive Ref = Z @ Y @ X @ M @ X^(-1) @ Y^(-1) @ Z^(-1). Check if Ref is valid involution.

**Results**: Random rotors almost never produce valid reflectors.

**Why it failed**: Probability of random rotors producing valid Ref is astronomically low.

### 5.6 Sample-Based Inner Derivation ⚠️
**Approach**: For given X, derive Inner from sample. Check consistency.

**Key finding**: **ALL X notch positions give 0 Inner consistency errors!**

**Why this is interesting**: The sample constraint alone doesn't uniquely determine X. We need additional constraints (involution validity, no fixed points).

---

## 6. Invalid Hypotheses

| Hypothesis | Why Invalid |
|------------|-------------|
| Reflector has 2 fixed points | rotor_cipher.py shows 13 pairs, 0 fixed points |
| Group consistency uniquely determines rotors | Multiple solutions exist |
| RY=EWJPHLX... and RZ=TZEOYS... are correct | Don't produce valid sample encryption |
| Sample Inner consistency determines X | All X values satisfy this |
| Random search will converge | Search space too large |

---

## 7. Remaining Uncertainties

### 7.1 Critical Unknowns
- [ ] True RX wiring
- [ ] True RY wiring
- [ ] True RZ wiring
- [ ] True Reflector (13 pairs)
- [ ] X notch position
- [ ] Y notch position

### 7.2 Unverified Assumptions
- Is the "0 error" RY from Y-first groups even close to correct?
- Is the "0 error" RZ from Z-first groups even close to correct?
- Are there additional constraints we haven't exploited?

---

## 8. Key Mathematical Insights (Not Yet Implemented)

### 8.1 Involution Constraint ⭐
From the sample, for each character i:
```
Inner[X[a_i]] = X[h_i]  where a_i = pb[pt_i], h_i = pb^(-1)[ct_i]
```

Since Inner is an involution:
- **(X[a_i], X[h_i]) forms a swap pair**
- **No fixed points**: X[a_i] ≠ X[h_i]
- **Exactly 13 disjoint pairs** must cover all 26 letters

**This should dramatically filter X candidates!**

### 8.2 Cross-Order Inner Relationship
For same (Y, Z, Ref):
- XYZ: `Inner_xyz = Y^(-1) @ Z^(-1) @ Ref @ Z @ Y`
- XZY: `Inner_xzy = Z^(-1) @ Y^(-1) @ Ref @ Y @ Z`

These are **different** permutations. The correct X must work with both.

### 8.3 Conjugacy Structure
For consecutive positions a, b in same group:
```
M_a = D^(-1) @ M_b @ D  where D = X(a)^(-1) @ X(b)
```
D has specific structure based on X_base. This constrains X algebraically.

---

## 9. Prioritized Next Steps

### Priority 1: Implement Involution Validity Check
```python
def is_valid_inner_candidate(X, x_notch, sample_pairs):
    """
    Check if X produces valid Inner from sample.
    Inner must be involution with no fixed points.
    """
    inner_map = {}
    for i, (a, h) in enumerate(sample_pairs):
        x_pos = get_x_position(i, x_notch)
        X_p = rotor_perm(X, x_pos)
        x_a, x_h = X_p[a], X_p[h]

        if x_a == x_h:  # Fixed point - invalid
            return False
        if x_a in inner_map and inner_map[x_a] != x_h:
            return False
        inner_map[x_a] = x_h
        inner_map[x_h] = x_a

    return len(inner_map) == 26  # All 26 letters covered
```

### Priority 2: Search X with Involution Filter
1. For each X notch position (26 options)
2. Search X candidates
3. Filter by involution validity
4. Should dramatically reduce candidate space

### Priority 3: Derive (Y, Z, Ref) from Valid Inner
Once we have valid X and Inner:
```
Inner = Y(y)^(-1) @ Z(z)^(-1) @ Ref @ Z(z) @ Y(y)
```
Use log data Y-first and Z-first groups to constrain Y, Z, Ref.

### Priority 4: Cross-Validate with Log Data
Verify candidate (RX, RY, RZ, Ref) against all 56 complete permutations.

### Priority 5: Verify Against Sample
Must achieve 35/35 matches on sample encryption.

---

## 10. Code Files Reference

| File | Purpose | Status |
|------|---------|--------|
| `rotor_cipher.py` | Original cipher implementation | Reference |
| `rotor_cipher.log` | Challenge log data | Data source |
| `analyze_perms.py` | Build complete permutations | Working |
| `notch_analysis.py` | Analyze X notch effects | Working |
| `sample_aware_search.py` | Search with notch awareness | Partial |
| `combined_search.py` | Combined log+sample search | Not converging |
| `solve_algebraic.py` | Algebraic approach attempt | Not converging |

---

## 11. Session Notes

**Session Date**: 2026-01-10

**Key realization**: The sample-based Inner consistency check passes for ALL X values. This means we MUST use the involution/fixed-point constraints to filter candidates. This was the missing piece.

**Next action**: Implement involution validity filter and search for X candidates that produce valid Inner structures.

---

*Last updated: 2026-01-10*
