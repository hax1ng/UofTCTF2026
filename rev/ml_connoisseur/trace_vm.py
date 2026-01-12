#!/usr/bin/env python3
"""
Trace the VM execution by instrumenting the model.
"""

import torch
import torch.nn.functional as F
import numpy as np
import sys
sys.path.insert(0, '/home/kali/Downloads/UofTCTF2026/rev/ml_connoisseur')
import model as model_obf
from PIL import Image

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Find entry class
entry_class = None
for name in dir(model_obf):
    obj = getattr(model_obf, name)
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        break

print(f"Found entry class: {entry_class.__name__}")

# Load model
model = entry_class()
model.load_state_dict(weights)
model.eval()

# Get parameters
vm_inst = weights['G0gosqu1d.G0G0sqU1D']  # [5000, 4]
num_inst = int(weights['G0gosqu1d.GOg0SQU1d'].item())  # 631
perm1 = weights['G0gosqu1d.goGosqUId']  # [3, 65536]
perm2 = weights['G0gosqu1d.GOg0SQUid']  # [3, 65536]
mean = weights['G0gosqu1d.g0G0sQU1d']   # [3]
std = weights['G0gosqu1d.gog0sqU1d']    # [3]

# Get conv kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys]
print(f"Number of conv kernels: {len(kernels)}")

# Analyze VM instructions
print(f"\n=== VM Analysis ===")
print(f"Total instructions: {num_inst}")

# Count opcodes
opcode_counts = {}
for i in range(num_inst):
    op = int(vm_inst[i, 0].item())
    opcode_counts[op] = opcode_counts.get(op, 0) + 1

print(f"\nOpcode frequencies:")
for op in sorted(opcode_counts.keys()):
    print(f"  Opcode {op}: {opcode_counts[op]} times")

# Group instructions by opcode
print(f"\nSample instructions for each opcode:")
for op in sorted(opcode_counts.keys()):
    samples = []
    for i in range(num_inst):
        if int(vm_inst[i, 0].item()) == op:
            samples.append((i, vm_inst[i].tolist()))
            if len(samples) >= 3:
                break
    print(f"  Opcode {op}:")
    for idx, inst in samples:
        print(f"    [{idx}]: {inst}")

# Now let's simulate the VM!
# Based on opcodes 0-10, let me guess the operations:
# 0: normalize input
# 1: permute (apply permutation)
# 2: reshape
# 3: chunk/split
# 4: add registers
# 5: relu
# 6: conv2d
# 7: concat
# 8: swap registers
# 9: multiply/scale
# 10: some other op

# Create test input
print("\n=== Testing with example image ===")
img = Image.open('examples/0.png').convert('RGB')
img = img.resize((256, 256), Image.BILINEAR)
arr = np.array(img, dtype=np.float32) / 255.0
input_tensor = torch.from_numpy(arr).permute(2, 0, 1).contiguous().unsqueeze(0)

# Hook to capture feature output
feature_output = None
def hook_feature(module, input, output):
    global feature_output
    feature_output = output.clone()

model.G0gosqu1d.register_forward_hook(hook_feature)

# Run actual model
with torch.no_grad():
    output = model(input_tensor)
print(f"Model output: {output.item()}")
print(f"Feature shape: {feature_output.shape}")
print(f"Feature range: [{feature_output.min():.4f}, {feature_output.max():.4f}]")

# Get reference
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)
mse = ((feature_output - reference) ** 2).mean().item()
print(f"MSE with reference: {mse:.6f}")

# Now simulate step by step
print("\n=== VM Simulation ===")

# Initialize registers (let's say we have 10 registers for tensors)
registers = [None] * 20

# Start with normalized input
x = (input_tensor - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
registers[0] = x

conv_idx = 0
instruction_log = []

for i in range(min(num_inst, 100)):  # First 100 instructions
    op = int(vm_inst[i, 0].item())
    a1 = int(vm_inst[i, 1].item())
    a2 = int(vm_inst[i, 2].item())
    a3 = int(vm_inst[i, 3].item())

    # Log
    log_entry = f"[{i}] op={op} ({a1}, {a2}, {a3})"

    try:
        if op == 0:  # Normalize
            registers[0] = x
            log_entry += f" → normalize input, stored in r0: {registers[0].shape}"
        elif op == 1:  # Permute/reshape
            if registers[a1] is not None:
                r = registers[a1]
                if r.numel() == 196608:  # 3*256*256
                    r = r.view(1, 3, 65536)
                    for c in range(3):
                        r[0, c] = torch.gather(r[0, c], 0, perm1[c].long())
                    r = r.view(1, 192, 32, 32)
                    registers[a2] = r
                    log_entry += f" → permute r{a1}, stored in r{a2}: {r.shape}"
                else:
                    log_entry += f" → permute r{a1} (shape={r.shape}), skipped"
            else:
                log_entry += f" → permute r{a1} (None), skipped"
        elif op == 2:  # Reshape
            if registers[a1] is not None:
                log_entry += f" → reshape r{a1}: {registers[a1].shape}"
        elif op == 3:  # Chunk/split
            log_entry += f" → chunk r{a1} into parts"
        elif op == 4:  # Add
            log_entry += f" → add r{a2} + r{a3}, store in r{a1}"
        elif op == 5:  # ReLU
            if registers[a1] is not None:
                registers[a1] = F.relu(registers[a1])
                log_entry += f" → relu r{a1}"
        elif op == 6:  # Conv2d
            log_entry += f" → conv2d r{a1} with kernel {a2}"
        elif op == 7:  # Concat
            log_entry += f" → concat r{a2}, r{a3} into r{a1}"
        elif op == 8:  # Swap
            log_entry += f" → swap r{a1}, r{a2}"
        elif op == 9:  # Scale/multiply
            log_entry += f" → scale r{a1}"
        elif op == 10:  # Other
            log_entry += f" → op10 r{a1}"

    except Exception as e:
        log_entry += f" → ERROR: {e}"

    instruction_log.append(log_entry)

# Print first 50 instructions
for entry in instruction_log[:50]:
    print(entry)
