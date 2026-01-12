#!/usr/bin/env python3
"""
Trace the actual model by injecting hooks to capture intermediate values.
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

# Capture feature extractor output
feature_output = None
def hook_feature(module, input, output):
    global feature_output
    feature_output = output.clone()
    print(f"Feature extractor output shape: {output.shape}")
    print(f"Feature extractor output range: [{output.min():.4f}, {output.max():.4f}]")

# Register hook on G0gosqu1d (feature extractor)
model.G0gosqu1d.register_forward_hook(hook_feature)

# Get reference for comparison
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)
print(f"Reference shape: {reference.shape}")
print(f"Reference range: [{reference.min():.4f}, {reference.max():.4f}]")

# Test with example image
print("\n=== Testing with examples/0.png ===")
img = Image.open('examples/0.png').convert('RGB')
img = img.resize((256, 256), Image.BILINEAR)
arr = np.array(img, dtype=np.float32) / 255.0
tensor = torch.from_numpy(arr).permute(2, 0, 1).contiguous().unsqueeze(0)

with torch.no_grad():
    output = model(tensor)
    print(f"Model output: {output.item()}")

if feature_output is not None:
    mse = ((feature_output - reference) ** 2).mean().item()
    print(f"MSE with reference: {mse:.6f}")

# Now test with my computed inverse solution
print("\n=== Testing with computed inverse solution ===")

perm = weights['G0gosqu1d.goGosqUId']
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)

ref_flat = reference.view(192, 1024)
inverted = inverse_matrix @ ref_flat
inverted = inverted.view(1, 192, 32, 32)

print(f"Inverted features shape: {inverted.shape}")
print(f"Inverted features range: [{inverted.min():.4f}, {inverted.max():.4f}]")

# Verify inverse convolution works
test_conv = inverted.view(192, 1024)
for k in kernels:
    test_conv = k.squeeze().float() @ test_conv
test_conv = test_conv.view(1, 192, 32, 32)
conv_mse = ((test_conv - reference) ** 2).mean().item()
print(f"MSE after re-applying convs to inverted: {conv_mse:.10f}")

# Now reverse the rest
inv_flat = inverted.view(1, 3, 65536)
result = torch.zeros_like(inv_flat)
for c in range(3):
    result[0, c].scatter_(0, perm[c].long(), inv_flat[0, c])

result_img = result.view(1, 3, 256, 256)
solution = result_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

print(f"\nSolution tensor range: [{solution.min():.4f}, {solution.max():.4f}]")

with torch.no_grad():
    output = model(solution)
    print(f"Model output with unclamped solution: {output.item()}")

if feature_output is not None:
    mse = ((feature_output - reference) ** 2).mean().item()
    print(f"MSE of solution's features with reference: {mse:.6f}")

# Compare feature output to what we expect
print("\n=== Comparing feature outputs ===")
print(f"Expected (reference): range [{reference.min():.4f}, {reference.max():.4f}]")
print(f"Actual (from model): range [{feature_output.min():.4f}, {feature_output.max():.4f}]")
print(f"Difference: max={abs(feature_output - reference).max():.4f}, mean={abs(feature_output - reference).mean():.4f}")
