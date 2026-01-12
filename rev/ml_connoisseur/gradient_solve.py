#!/usr/bin/env python3
"""
Gradient-based optimization to find the solution image.
Uses a simplified approach with checkpointing.
"""

import torch
import torch.nn.functional as F
import numpy as np
from PIL import Image
import sys
import time

print("Loading model...")

# Load model
with open('model.py', 'r') as f:
    model_code = f.read()

model_ns = {}
exec(compile(model_code, 'model.py', 'exec'), model_ns)

# Find entry class
entry_class = None
for key, val in model_ns.items():
    if isinstance(val, type) and hasattr(val, '__entry__') and val.__entry__ is True:
        entry_class = val
        print(f"Found entry class: {key}")
        break

if entry_class is None:
    print("Could not find entry class!")
    sys.exit(1)

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Create model
model = entry_class()
model.load_state_dict(weights)
model.eval()

print("Model loaded successfully")

# Get reference
ref = model.G0gosqu1d.get_ref()
print(f"Reference shape: {ref.shape}")
print(f"Reference range: [{ref.min():.4f}, {ref.max():.4f}]")

# Get normalization params
mean = model.G0gosqu1d.g0G0sQU1d.view(1, 3, 1, 1)
std = model.G0gosqu1d.gog0sqU1d.view(1, 3, 1, 1)

print(f"Mean: {mean.squeeze()}")
print(f"Std: {std.squeeze()}")

# Initialize input image (start from gray)
input_img = torch.full((1, 3, 256, 256), 0.45, dtype=torch.float32, requires_grad=True)

# Optimizer
optimizer = torch.optim.Adam([input_img], lr=0.1)

print("\nStarting optimization...")
print("This will be slow - each forward pass takes ~30-60 seconds")

best_mse = float('inf')
best_output = None

for iteration in range(10):  # Limited iterations due to slow model
    start_time = time.time()

    optimizer.zero_grad()

    # Clamp to valid range
    input_clamped = torch.clamp(input_img, 0, 1)

    # Get features
    try:
        with torch.enable_grad():
            features = model.G0gosqu1d(input_clamped)
    except Exception as e:
        print(f"Error in forward pass: {e}")
        break

    # Compute MSE loss
    mse = ((features - ref) ** 2).mean()

    elapsed = time.time() - start_time
    print(f"Iteration {iteration}: MSE = {mse.item():.6f}, Time = {elapsed:.1f}s")

    if mse.item() < best_mse:
        best_mse = mse.item()
        # Save current best
        best_img = input_clamped.detach().clone()
        img_arr = (best_img.squeeze().permute(1, 2, 0).numpy() * 255).astype(np.uint8)
        Image.fromarray(img_arr).save(f'gradient_iter{iteration}_mse{mse.item():.4f}.png')
        print(f"  Saved checkpoint (best so far)")

        if mse.item() < 0.001:
            print("\n*** MSE below threshold! This should work! ***")
            Image.fromarray(img_arr).save('SOLUTION.png')
            break

    # Backward pass
    mse.backward()

    # Update
    optimizer.step()

print(f"\nBest MSE achieved: {best_mse:.6f}")
print(f"Target MSE: 0.001")

if best_mse < 0.001:
    print("\nSOLUTION FOUND!")
else:
    print(f"\nNeed to reduce MSE by factor of {best_mse / 0.001:.2f}")
