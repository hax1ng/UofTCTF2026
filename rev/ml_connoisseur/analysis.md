# ML Connoisseur CTF Challenge - Analysis Report

**Challenge:** ML Connoisseur (500 points, 0 solves)
**Category:** Reverse Engineering / Machine Learning
**Author:** SteakEnthusiast
**Analysis Date:** 2026-01-09

---

## 1. Challenge Overview

**Description:**
> Tong Nian is a talented machine learning student. She claims to have built a classifier, but never revealed what it is supposed to recognize. The model behaves oddly, and its purpose is unclear. Can you figure out what it's really classifying?

**Files Provided:**
| File | Size | Description |
|------|------|-------------|
| `chal.py` | 3.9 KB | Obfuscated entry point script |
| `model.py` | 442 KB | Heavily obfuscated PyTorch model |
| `weights.pt` | 104 MB | Model weights |
| `examples/` | ~2.5 KB | 10 digit images (0.png - 9.png) |
| `requirements.txt` | 32 B | torch, torchvision, pillow, numpy |

**Goal:** Find an input image that makes the model output > 9 (triggering "you got it!")

---

## 2. Known Facts and Verified Behaviors

### 2.1 Entry Point (chal.py)

**Obfuscation:** XOR encoding with key 42 (`k=42`)

**Decoded Logic:**
```python
# Loads image, resizes to 256x256, normalizes
# Runs through model
# If output > 9: prints "you got it!"
# Else: prints the digit (0-9)
```

**Key Functions:**
- `__s(a, k=42)` - XOR decoder
- `__gi(m, n)` - getattr from imported module
- `__bi(n)` - get builtin by name

### 2.2 Model Architecture

**Entry Class:** `G0G0sQuid` at line 1717 with `__entry__ = True`

**Submodules:**
| Name | Class | Purpose |
|------|-------|---------|
| `G0gosqu1d` | `g0gO` | Feature extractor |
| `G0Gosquid` | `g0goSqU1D` | 10-class classifier |

**Data Flow:**
```
Input [1, 3, 256, 256]
    ↓
Feature Extractor (G0gosqu1d) → Features [1, 192, 32, 32]
    ↓
Compare MSE with Reference
    ↓
If MSE < 0.001: return fixed_value > 9
Else: return Classifier(input).argmax()
```

### 2.3 Critical Code Locations (model.py)

| Line | Purpose |
|------|---------|
| 781 | `class g0gO` - Feature extractor class |
| 1341 | `g0gO.forward()` - Feature extraction |
| 1455 | `g0gO.get_ref()` - Returns reference tensor |
| 1717 | `class G0G0sQuid` - Entry class |
| 1812 | `G0G0sQuid.forward()` - Main forward pass |
| 1860 | `G0GosquId = self.G0gosqu1d(input)` - Extract features |
| 1864 | `gOgosquid = self.G0Gosquid(input)` - Classify |
| 1872 | `condition = MSE < self.GoGOsQu1d` - Threshold check |
| 1876 | `return torch.where(condition, fixed, argmax)` - Conditional return |
| 1878 | `MSE = (features - reference).pow(2).mean(dim=(1,2,3))` |
| 1884 | `reference = self.G0gosqu1d.get_ref()` - Get reference |

### 2.4 Weight Analysis

**Verified Buffer Contents:**

| Buffer Name | Shape | Type | Value/Purpose |
|-------------|-------|------|---------------|
| `GoGOsQu1d` | scalar | float32 | **0.001** (MSE threshold) |
| `G0gosqu1d.G0gOSQU1d` | (32,) | int64 | **Target digits:** `[5,1,4,4,7,7,3,4,7,4,1,1,3,8,4,5,7,4,9,9,1,5,5,7,9,1,3,8,6,3,1,2]` |
| `G0gosqu1d.GOg0SQU1d` | scalar | int64 | **631** (instruction count) |
| `G0gosqu1d.GOg0SQu1D` | (65536,) | float32 | Reference buffer 1, range [-8.77, 5.99] |
| `G0gosqu1d.G0G0SQu1D` | (65536,) | float32 | Reference buffer 2, range [-7.39, 7.30] |
| `G0gosqu1d.GOG0squ1D_61074` | (65536,) | float32 | Reference buffer 3, range [-6.29, 5.86] |
| `G0gosqu1d.goGosqUId` | (3, 65536) | int64 | Permutation indices 1 |
| `G0gosqu1d.GOg0SQUid` | (3, 65536) | int64 | Permutation indices 2 |
| `G0gosqu1d.GoGosqU1d` | (23592960,) | float32 | 120 templates = 120 × 3 × 256 × 256 |
| `G0gosqu1d.g0G0sQU1d` | (3,) | float32 | Mean: [0.45, 0.45, 0.45] |
| `G0gosqu1d.gog0sqU1d` | (3,) | float32 | Std: [0.2, 0.2, 0.2] |
| `G0gosqu1d.G0G0sqU1D` | (5000, 4) | int64 | VM instructions (first 631 used) |
| `G0gosqu1d.GOg0sqU1d.0-31` | (192, 192, 1, 1) | float32 | 32 convolution kernels |

**Reference Tensor Construction:**
```python
# In get_ref():
reference = torch.cat([GOg0SQu1D, G0G0SQu1D, GOG0squ1D_61074], dim=0)
return reference.view(1, 192, 32, 32)
```

### 2.5 Feature Extractor VM

The feature extractor (`g0gO`) implements a virtual machine:

**Instruction Format:** `[opcode, arg1, arg2, arg3]`

**Statistics (first 631 instructions):**
| Opcode | Count | Possible Operation |
|--------|-------|-------------------|
| 0 | 1 | Initialization |
| 1 | 1 | Initialization |
| 2 | 1 | Initialization |
| 3 | 32 | Convolution ops (matches 32 kernels) |
| 4 | 192 | Channel ops (matches 192 output channels) |
| 5 | 128 | Unknown |
| 6 | 64 | Unknown |
| 7 | 32 | Unknown |
| 8 | 32 | Unknown |
| 9 | 82 | Unknown |
| 10 | 66 | Unknown |

**Argument Ranges:**
- arg1: 0-4 (5 values)
- arg2: 0-4 (5 values)
- arg3: 0-191 (192 values, matches output channels)

---

## 3. Observed Artifacts and Evidence

### 3.1 Template Analysis

**120 Templates Characteristics:**
- All have near-identical statistics (variance ~0.0003)
- Values centered around 0, range [-0.034, 0.034]
- Appear to be noise patterns, not actual images
- Max difference between templates: ~0.067

**Interpretation:** Templates are NOT recognizable images but structured noise patterns, possibly used in feature extraction.

### 3.2 Reference Features

- Shape: [1, 192, 32, 32] = 196,608 values
- Range: [-8.77, 7.30] (feature space, not pixel space)
- Alternative view: [3, 65536] = 3 × 256 × 256 (image-like)

### 3.3 Performance Issues

**Model Execution Time:** ~30-60 seconds per forward pass

**Cause:** Control flow flattening obfuscation:
```python
while True:
    if state == X:
        # do something
        state = Y
        continue
    if state == Z:
        break
```

---

## 4. Techniques Attempted and Results

### 4.1 Direct Image Testing

| Image | Result | Notes |
|-------|--------|-------|
| examples/0.png | 0 | Normal digit classification |
| Template 0 (denormalized) | 0 | |
| Template 0 (raw) | 9 | Close but not > 9 |
| Gray (128,128,128) | 0 | |
| Random noise | 0 | |
| Permutation inversions | 0 | Multiple attempts |

### 4.2 Feature Analysis

**Tested MSE Values:**
| Input | MSE to Reference |
|-------|------------------|
| examples/0.png | 13.44 |
| Template 0 | 16.76 |
| Direct template comparison | ~4.1 |

**Required:** MSE < 0.001

### 4.3 Reconstruction Attempts

| Method | Result |
|--------|--------|
| Reference as image (normalized) | Output 0 |
| Reference with inverse perm1 | Output 0 |
| Reference with inverse perm2 | Output 0 |
| Gather with perm1 | Output 0 |
| Gather with perm2 | Output 0 |
| Tiled patches by 32 digits | Output 0 |
| Sum of templates by digits | Output 0 |
| Average of all templates | Output 0 |

### 4.4 Optimization Attempts

| Method | Issue |
|--------|-------|
| Gradient descent (Adam) | Timeout - model too slow |
| L-BFGS | Timeout |
| Direct optimization | One forward pass takes ~30s |

### 4.5 Data Decoding Attempts

| Interpretation | Result |
|----------------|--------|
| 32 digits as ASCII (various offsets) | No readable text |
| 32 digits as hex | "QDw4t8EtW8c" (nonsense) |
| Column 3 of instructions as ASCII | No clear pattern |
| 631 as meaningful value | 0x277, no clear meaning |

---

## 5. Invalid Hypotheses and Misdirections

### 5.1 Rejected Hypotheses

| Hypothesis | Evidence Against |
|------------|------------------|
| Templates are actual digit images | All have variance ~0.0003, noise-like |
| Templates are organized by digit class (12 per digit) | All templates nearly identical |
| Reference can be directly converted to input image | MSE still >> 0.001 |
| Permutation indices invert feature extraction | Inverse permutation doesn't produce valid input |
| 32 digits directly encode the flag | Flag `uoftctf{51447734741138457499155791386312}` is INCORRECT |
| One of the templates is the solution | Tested multiple, all return 0-9 |

### 5.2 Misdirections Identified

1. **Template naming:** Looked like MNIST-style digit templates but are noise
2. **32 digits:** Appear significant but not the direct flag
3. **Permutation indices:** Present but unclear how they're used in forward pass
4. **Slow model:** Makes brute-force and optimization impractical

---

## 6. Remaining Uncertainties

### 6.1 Critical Unknowns

1. **What does the VM actually compute?**
   - 631 instructions with 11 opcodes
   - Transforms input somehow to features
   - Need to reverse-engineer each opcode

2. **How are permutation indices used?**
   - Two [3, 65536] permutation buffers exist
   - Not clear where in forward pass they're applied

3. **What's the relationship between templates and solution?**
   - 120 noise-like templates stored
   - Possibly combined in specific way to produce solution

4. **Is the solution an actual image or computed value?**
   - Could be a specific pixel pattern
   - Could be synthesized from model internals

### 6.2 Unexplored Areas

1. **Full VM disassembly** - What each of 11 opcodes does
2. **Convolution kernel analysis** - 32 kernels of [192, 192, 1, 1]
3. **Classifier pathway** - Separate from feature extractor
4. **Dynamic analysis** - Running with debugger to trace execution

---

## 7. Prioritized Next Steps

### High Priority

1. **Reverse-engineer VM opcodes**
   - Focus on the `GogOsqu1D` method (line 1299)
   - Determine what each of 11 opcodes does
   - May reveal how input maps to features

2. **Trace permutation usage**
   - Search model.py for references to `goGosqUId` and `GOg0SQUid`
   - Determine where/how permutations are applied

3. **Analyze `GogOsqu1D` method in detail**
   - This is called for each of 631 instructions
   - Understanding it reveals the transformation

### Medium Priority

4. **Create simplified feature extractor**
   - Extract just the mathematical operations
   - Remove control flow obfuscation
   - Enable fast optimization

5. **Investigate convolution kernels**
   - 32 kernels may encode specific transformations
   - Could be invertible

6. **Check for hidden model states**
   - Are there additional buffers not in weights.pt?
   - Runtime-computed values?

### Lower Priority

7. **Brute-force with GPU acceleration**
   - If model can be simplified, run many candidates

8. **Alternative flag interpretations**
   - Other encodings of the 32 digits
   - Hidden data in other weight tensors

---

## 8. Quick Reference

### File Locations
```
/home/kali/Downloads/UofTCTF2026/ml-connoisseur/
├── chal.py          # Entry point
├── model.py         # Obfuscated model (key lines: 781, 1299, 1341, 1455, 1717, 1812, 1860-1888)
├── weights.pt       # Model weights
├── examples/        # Digit images 0-9
└── analysis.md      # This file
```

### Key Values
```python
MSE_THRESHOLD = 0.001
INSTRUCTION_COUNT = 631
TARGET_DIGITS = [5,1,4,4,7,7,3,4,7,4,1,1,3,8,4,5,7,4,9,9,1,5,5,7,9,1,3,8,6,3,1,2]
MEAN = [0.45, 0.45, 0.45]
STD = [0.2, 0.2, 0.2]
REFERENCE_SHAPE = [1, 192, 32, 32]
INPUT_SHAPE = [1, 3, 256, 256]
```

### Commands
```bash
# Test an image
python3 chal.py <image_path>

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Get reference
m = entry_class()
m.load_state_dict(weights)
ref = m.G0gosqu1d.get_ref()  # [1, 192, 32, 32]
```

---

## 9. Session Log

| Time | Action | Result |
|------|--------|--------|
| Start | Read chal.py, decoded XOR obfuscation | Found entry logic |
| +10m | Analyzed model.py structure | Found entry class G0G0sQuid |
| +20m | Extracted weight buffer info | Found 32 digits, reference, templates |
| +30m | Identified MSE check mechanism | Lines 1872-1878 |
| +45m | Tested template images | All return 0-9 |
| +60m | Attempted gradient optimization | Timeout due to slow model |
| +75m | Analyzed VM structure | Found 631 instructions, 11 opcodes |
| +90m | Tested permutation inversions | No success |
| +105m | Tested flag hypothesis | INCORRECT |
| +120m | Created this analysis report | Current state |

---

*Last Updated: 2026-01-10*

---

## 10. Recent Session Findings (2026-01-10)

### 10.1 Critical Correction: ALL Functions Are XOR

**Previous Assumption:** `G0G0SQU1D_169432(a, b)` was addition
**Corrected:** `G0G0SQU1D_169432(a, b) → a ^ b` (XOR like all others)

**Evidence:** Line 465 in model.py shows `return gOgosqU1D ^ g0G0SqU1d`

**Decoded Constants:**
| Constant | Decoded Value |
|----------|---------------|
| Fixed return value (when MSE < 0.001) | **10** (which is > 9) |
| XOR of all 32 target digits | **10** (matches!) |
| dim values for MSE | 1, 2, 3 |
| pow value | 2 (squared error) |

### 10.2 Forward Pass Verified Structure

```python
# 1. Input: [1, 3, 256, 256]
# 2. Normalize: (x - mean) / std  where mean=0.45, std=0.2
# 3. Flatten: [1, 3, 65536]
# 4. Permute via gather(dim=2, index=perm1)
# 5. Reshape to [1, 192, 32, 32]
# 6. Apply 32 1x1 convolutions sequentially
# 7. Compare to reference via MSE
```

### 10.3 Inversion Attempt Results

**Convolution Chain Properties:**
- 32 kernels of shape [192, 192, 1, 1]
- Forward matrix determinant: 1.000034 (invertible)
- Inverse matrix computed successfully

**Inversion Success:**
```
MSE with continuous inverted tensor: 0.0000000000
MSE threshold: 0.001
```

**But Still Fails:**
- After PNG save/load (8-bit discretization): model returns digit 0
- Precision loss from clamping values outside [0,1] to valid range
- Inverted tensor range: [-0.47, 1.65] (needs clamping)

### 10.4 Key Scripts Created

| Script | Purpose | Status |
|--------|---------|--------|
| `decode_constants2.py` | Correct XOR-based constant decoder | ✓ Complete |
| `trace_model.py` | Weight analysis and inverse computation | ✓ Complete |
| `trace_forward.py` | Forward pass simulation | ✓ Complete |
| `proper_invert.py` | Systematic inversion | ✓ MSE=0 continuous, fails discretized |
| `gradient_optimize.py` | Gradient optimization | Timeout |
| `final_attempt.py` | Comprehensive testing | All return digits 0-9 |

### 10.5 Remaining Blocker

The mathematical inverse produces MSE=0 in continuous space, but:
1. PNG format discretizes to 8-bit integers (0-255)
2. Values outside [0,1] get clamped
3. BILINEAR resize in chal.py may alter values
4. Combined precision loss pushes MSE above 0.001

### 10.6 Potential Solutions

1. **Find PNG-robust solution:** Some input image where 8-bit discretization still results in MSE < 0.001
2. **Modify precision:** Test with 16-bit formats or different image formats
3. **Patch the model:** If allowed, skip the image loading discretization
4. **Better optimization:** Optimize in integer pixel space directly
