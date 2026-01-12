#!/usr/bin/env python3
"""
Test the solution by directly passing the tensor to the model (bypassing PNG).
"""

import torch
import torch.nn.functional as F
import numpy as np
import sys
sys.path.insert(0, '/home/kali/Downloads/UofTCTF2026/rev/ml_connoisseur')
import model as model_obf

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Find entry class
entry_class = None
for name in dir(model_obf):
    obj = getattr(model_obf, name)
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        break

if entry_class is None:
    print("Entry class not found!")
    sys.exit(1)

print(f"Found entry class: {entry_class.__name__}")

# Load model
model = entry_class()
model.load_state_dict(weights)
model.eval()

# Get reference and other parameters
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)
perm = weights['G0gosqu1d.goGosqUId']
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']

# Get convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

# Compute inverse solution
print("\n=== Computing inverse solution ===")
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)

ref_flat = reference.view(192, 1024)
inverted = inverse_matrix @ ref_flat
inverted = inverted.view(1, 192, 32, 32)

inv_flat = inverted.view(1, 3, 65536)
result = torch.zeros_like(inv_flat)
for c in range(3):
    result[0, c].scatter_(0, perm[c].long(), inv_flat[0, c])

result_img = result.view(1, 3, 256, 256)
solution = result_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

print(f"Solution tensor range: [{solution.min():.4f}, {solution.max():.4f}]")

# Test 1: Unclamped solution
print("\n=== Test 1: Unclamped solution ===")
with torch.no_grad():
    output = model(solution)
    print(f"Model output: {output.item()}")
    if output.item() > 9:
        print("SUCCESS! (unclamped)")

# Test 2: Clamped solution
print("\n=== Test 2: Clamped [0,1] solution ===")
solution_clamped = solution.clamp(0, 1)
with torch.no_grad():
    output = model(solution_clamped)
    print(f"Model output: {output.item()}")
    if output.item() > 9:
        print("SUCCESS! (clamped)")

# Test 3: Quantized solution (8-bit)
print("\n=== Test 3: Quantized 8-bit solution ===")
solution_q = ((solution_clamped * 255).round() / 255)
with torch.no_grad():
    output = model(solution_q)
    print(f"Model output: {output.item()}")
    if output.item() > 9:
        print("SUCCESS! (quantized)")

# Test 4: PNG round-trip simulation
print("\n=== Test 4: PNG round-trip simulation ===")
from PIL import Image
import numpy as np

# Save as PNG
img_np = (solution_clamped.squeeze(0).permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_np).save('/tmp/test_solution.png')

# Load back (mimicking chal.py)
img = Image.open('/tmp/test_solution.png').convert('RGB')
img = img.resize((256, 256), Image.BILINEAR)  # This is what chal.py does
arr = np.array(img, dtype=np.float32) / 255.0
tensor = torch.from_numpy(arr).permute(2, 0, 1).contiguous().unsqueeze(0)

with torch.no_grad():
    output = model(tensor)
    print(f"Model output: {output.item()}")
    if output.item() > 9:
        print("SUCCESS! (PNG round-trip)")
    else:
        # Calculate the MSE to understand how far we are
        # We need to trace through the model to get features
        pass

print("\n=== Comparing pixel changes from PNG round-trip ===")
diff = (solution_clamped - tensor).abs()
print(f"Max pixel difference: {diff.max():.6f}")
print(f"Mean pixel difference: {diff.mean():.6f}")
print(f"Number of pixels > 0.001 diff: {(diff > 0.001).sum().item()}")
