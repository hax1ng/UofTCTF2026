#!/usr/bin/env python3
"""
Gradient descent on actual model. Very slow but might work.
"""

import torch
import torch.nn.functional as F
import numpy as np
import sys
sys.path.insert(0, '/home/kali/Downloads/UofTCTF2026/rev/ml_connoisseur')
import model as model_obf
from PIL import Image
import time

print("Loading model...", flush=True)

weights = torch.load('weights.pt', map_location='cpu')

entry_class = None
for name in dir(model_obf):
    obj = getattr(model_obf, name)
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        break

model = entry_class()
model.load_state_dict(weights)
model.eval()  # Still need gradients to flow through

ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

# Capture features
feature_output = [None]
def hook_fn(module, input, output):
    feature_output[0] = output

model.G0gosqu1d.register_forward_hook(hook_fn)

# Get linear inverse as starting point
perm1 = weights['G0gosqu1d.goGosqUId']
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys]

forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)

ref_flat = reference.view(192, 1024)
pre_conv = inverse_matrix @ ref_flat
pre_conv_reshaped = pre_conv.view(1, 3, 65536)
solution_perm = torch.zeros_like(pre_conv_reshaped)
for c in range(3):
    solution_perm[0, c].scatter_(0, perm1[c].long(), pre_conv_reshaped[0, c])
solution_img = solution_perm.view(1, 3, 256, 256)
solution = solution_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

# Start optimization
x = solution.clone().clamp(0, 1).requires_grad_(True)
optimizer = torch.optim.Adam([x], lr=0.1)

print(f"Starting optimization...", flush=True)
best_mse = float('inf')
best_x = None

for i in range(10):
    start_time = time.time()

    optimizer.zero_grad()
    _ = model(x)
    features = feature_output[0]
    loss = ((features - reference) ** 2).mean()
    loss.backward()
    optimizer.step()

    with torch.no_grad():
        x.clamp_(0, 1)

    mse = loss.item()
    elapsed = time.time() - start_time

    if mse < best_mse:
        best_mse = mse
        best_x = x.clone().detach()

    print(f"Iter {i+1}: MSE={mse:.6f}, time={elapsed:.1f}s", flush=True)

    if mse < 0.001:
        print("*** SUCCESS! ***", flush=True)
        break

print(f"\nBest MSE: {best_mse:.6f}", flush=True)

# Save best result
if best_x is not None:
    result = best_x.squeeze(0).clamp(0, 1)
    img_np = (result.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_np).save('gradient_result.png')
    print("Saved gradient_result.png", flush=True)

    # Test with chal.py
    import subprocess
    result = subprocess.run(['python3', 'chal.py', 'gradient_result.png'],
                          capture_output=True, text=True, timeout=120)
    print(f"chal.py output: {result.stdout.strip()}", flush=True)
