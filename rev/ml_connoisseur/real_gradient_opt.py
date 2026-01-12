#!/usr/bin/env python3
"""
Use gradient descent directly with the actual model's forward pass.
Since the model is slow, we'll use a simplified approach.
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

# Find and load model
entry_class = None
for name in dir(model_obf):
    obj = getattr(model_obf, name)
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        break

model = entry_class()
model.load_state_dict(weights)
model.eval()

# Get reference
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

# Capture feature output
feature_output = None
def hook_feature(module, input, output):
    global feature_output
    feature_output = output

model.G0gosqu1d.register_forward_hook(hook_feature)

print("=" * 60)
print("Gradient Descent with Actual Model")
print("=" * 60)

# Start with random image
x = torch.rand(1, 3, 256, 256, requires_grad=True)
optimizer = torch.optim.LBFGS([x], lr=0.1, max_iter=5)

def closure():
    optimizer.zero_grad()
    # Forward pass
    _ = model(x)
    # MSE with reference
    loss = ((feature_output - reference) ** 2).mean()
    loss.backward()
    return loss

best_mse = float('inf')
best_x = None

for i in range(20):  # 20 iterations of LBFGS
    loss = optimizer.step(closure)
    mse = loss.item()

    if mse < best_mse:
        best_mse = mse
        best_x = x.clone().detach()

    print(f"Iteration {i+1}: MSE = {mse:.6f}")

    if mse < 0.001:
        print("*** SUCCESS! ***")
        break

print(f"\nBest MSE achieved: {best_mse:.6f}")

if best_x is not None:
    # Save the result
    result = best_x.squeeze(0).clamp(0, 1)
    img_np = (result.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_np).save('gradient_result.png')

    # Test with the saved PNG
    import subprocess
    result = subprocess.run(['python3', 'chal.py', 'gradient_result.png'],
                          capture_output=True, text=True, timeout=120)
    print(f"Model output for gradient_result.png: {result.stdout.strip().split()[-1]}")
