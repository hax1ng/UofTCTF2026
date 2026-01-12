#!/usr/bin/env python3
"""
Constrained optimization to find image with MSE < 0.001.
Uses projected gradient descent to keep pixels in [0,1].
Works with a simplified forward model since actual model is too slow.
"""

import torch
import torch.nn.functional as F
import numpy as np
from PIL import Image

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Get parameters
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)
perm1 = weights['G0gosqu1d.goGosqUId']
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys]

# Pre-compute forward matrix
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)

print("=== Constrained Optimization ===")
print(f"Reference shape: {reference.shape}")
print(f"Reference range: [{reference.min():.4f}, {reference.max():.4f}]")

def simulated_forward(x):
    """Simplified forward pass: normalize -> permute -> reshape -> conv chain"""
    # Normalize
    x_norm = (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
    # Permute
    x_flat = x_norm.view(1, 3, 65536)
    x_perm = torch.zeros_like(x_flat)
    for c in range(3):
        x_perm[0, c] = torch.gather(x_flat[0, c], 0, perm1[c].long())
    # Reshape
    x_reshaped = x_perm.view(1, 192, 32, 32)
    # Conv chain
    x_conv = (forward_matrix @ x_reshaped.view(192, 1024)).view(1, 192, 32, 32)
    return x_conv

# Start with the computed inverse solution
ref_flat = reference.view(192, 1024)
pre_conv = inverse_matrix @ ref_flat
pre_conv_reshaped = pre_conv.view(1, 3, 65536)
solution_perm = torch.zeros_like(pre_conv_reshaped)
for c in range(3):
    solution_perm[0, c].scatter_(0, perm1[c].long(), pre_conv_reshaped[0, c])
solution_img = solution_perm.view(1, 3, 256, 256)
solution = solution_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

print(f"\nInitial solution range: [{solution.min():.4f}, {solution.max():.4f}]")
init_mse = ((simulated_forward(solution) - reference) ** 2).mean().item()
print(f"Initial (unclamped) MSE: {init_mse:.10f}")

clamped_mse = ((simulated_forward(solution.clamp(0, 1)) - reference) ** 2).mean().item()
print(f"Clamped MSE: {clamped_mse:.6f}")

# Optimization: minimize MSE while keeping pixels in [0,1]
print("\n=== Running constrained optimization ===")

x = solution.clone().clamp(0, 1).requires_grad_(True)
optimizer = torch.optim.Adam([x], lr=0.001)

best_mse = float('inf')
best_x = None

for i in range(2000):
    optimizer.zero_grad()
    features = simulated_forward(x)
    loss = ((features - reference) ** 2).mean()
    loss.backward()
    optimizer.step()

    # Project back to [0, 1]
    with torch.no_grad():
        x.clamp_(0, 1)

    mse = loss.item()
    if mse < best_mse:
        best_mse = mse
        best_x = x.clone().detach()

    if (i + 1) % 200 == 0:
        print(f"Iteration {i+1}: MSE = {mse:.6f}")

    if mse < 0.001:
        print(f"\n*** SUCCESS at iteration {i+1}! MSE = {mse:.8f} ***")
        break

print(f"\nBest MSE: {best_mse:.6f}")

if best_x is not None:
    # Save result
    result = best_x.squeeze(0).clamp(0, 1)
    img_np = (result.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_np).save('constrained_opt_result.png')
    print("Saved constrained_opt_result.png")

    # Verify with simulated forward
    final_features = simulated_forward(best_x)
    final_mse = ((final_features - reference) ** 2).mean().item()
    print(f"Final verification MSE: {final_mse:.6f}")

# Also try with different starting points
print("\n=== Trying different starting points ===")

# Random start
torch.manual_seed(42)
x_rand = torch.rand(1, 3, 256, 256, requires_grad=True)
optimizer_rand = torch.optim.Adam([x_rand], lr=0.01)

for i in range(1000):
    optimizer_rand.zero_grad()
    features = simulated_forward(x_rand)
    loss = ((features - reference) ** 2).mean()
    loss.backward()
    optimizer_rand.step()
    with torch.no_grad():
        x_rand.clamp_(0, 1)

    if (i + 1) % 500 == 0:
        print(f"Random start - Iteration {i+1}: MSE = {loss.item():.6f}")

print(f"Random start final MSE: {loss.item():.6f}")

# Constant 0.5 start (zero after normalization)
x_const = torch.full((1, 3, 256, 256), 0.45, requires_grad=True)  # mean value
optimizer_const = torch.optim.Adam([x_const], lr=0.01)

for i in range(1000):
    optimizer_const.zero_grad()
    features = simulated_forward(x_const)
    loss = ((features - reference) ** 2).mean()
    loss.backward()
    optimizer_const.step()
    with torch.no_grad():
        x_const.clamp_(0, 1)

    if (i + 1) % 500 == 0:
        print(f"Constant start - Iteration {i+1}: MSE = {loss.item():.6f}")

print(f"Constant start final MSE: {loss.item():.6f}")
