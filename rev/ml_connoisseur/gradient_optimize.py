#!/usr/bin/env python3
"""
Use gradient descent to find an image that produces features matching the reference.
Start from the inverse solution and optimize to account for discretization.
"""

import torch
import torch.nn.functional as F
import numpy as np
from PIL import Image
import subprocess

weights = torch.load('weights.pt', map_location='cpu')

# Get reference as [1, 192, 32, 32]
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

# Get permutation
perm = weights['G0gosqu1d.goGosqUId']

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']

# Get convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

def forward_pass(img_tensor):
    """Simulate the model's feature extraction."""
    x = img_tensor.clone()
    # Normalize
    x = (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
    # Flatten
    x = x.view(1, 3, 65536)
    # Permute
    x = torch.gather(x, 2, perm.unsqueeze(0).long())
    # Reshape
    x = x.view(1, 192, 32, 32)
    # Apply convolutions
    for k in kernels:
        x = F.conv2d(x, k)
    return x

def quantize(x):
    """Simulate PNG save/load (8-bit discretization)."""
    x_clamped = x.clamp(0, 1)
    x_int = (x_clamped * 255).round() / 255
    return x_int

print("=" * 60)
print("Gradient-based optimization")
print("=" * 60)

# Start from inverse solution
# Compute inverse convolutions
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)

# Apply inverse to reference
ref_flat = reference.view(192, 1024)
inverted = inverse_matrix @ ref_flat
inverted = inverted.view(1, 192, 32, 32)

# Reshape to [1, 3, 65536]
inv_flat = inverted.view(1, 3, 65536)

# Inverse permutation (scatter)
result = torch.zeros_like(inv_flat)
for c in range(3):
    result[0, c].scatter_(0, perm[c].long(), inv_flat[0, c])

# Reshape and denormalize
result_img = result.view(1, 3, 256, 256)
result_img = result_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

print(f"Initial solution range: [{result_img.min():.4f}, {result_img.max():.4f}]")

# Compute initial MSE
features = forward_pass(result_img)
mse = ((features - reference) ** 2).mean()
print(f"Initial MSE (unclamped): {mse:.10f}")

# Quantize and check
result_q = quantize(result_img)
features_q = forward_pass(result_q)
mse_q = ((features_q - reference) ** 2).mean()
print(f"Initial MSE (quantized): {mse_q:.6f}")

# Gradient descent to find quantized solution
print("\n--- Gradient descent with differentiable quantization ---")

# Start with the clamped initial solution
x = result_img.clamp(0, 1).clone().requires_grad_(True)
optimizer = torch.optim.Adam([x], lr=0.001)

best_mse = float('inf')
best_img = None

for i in range(1000):
    optimizer.zero_grad()

    # Apply soft quantization (differentiable approximation)
    x_clamped = torch.sigmoid((x - 0.5) * 20) * 0.9 + 0.05
    x_q = x_clamped

    # Forward pass
    features = forward_pass(x_q)

    # MSE loss
    loss = ((features - reference) ** 2).mean()

    # Regularization to keep values in valid range
    reg = torch.relu(-x).mean() + torch.relu(x - 1).mean()
    total_loss = loss + 0.1 * reg

    total_loss.backward()
    optimizer.step()

    # Check actual quantized MSE
    with torch.no_grad():
        x_real = x.clamp(0, 1)
        x_real_q = quantize(x_real)
        features_real = forward_pass(x_real_q)
        mse_real = ((features_real - reference) ** 2).mean().item()

        if mse_real < best_mse:
            best_mse = mse_real
            best_img = x_real_q.clone()

        if (i + 1) % 100 == 0:
            print(f"Step {i+1}: loss={loss.item():.6f}, quantized_MSE={mse_real:.6f}")

print(f"\nBest quantized MSE: {best_mse:.6f}")
print(f"Threshold: 0.001")

if best_img is not None:
    # Save best result
    img_np = (best_img.squeeze(0).permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_np).save('gradient_optimized.png')

    def test_image(path):
        try:
            result = subprocess.run(['python3', 'chal.py', path], capture_output=True, text=True, timeout=120)
            return result.stdout.strip().split('\n')[-1]
        except Exception as e:
            return f"ERROR: {e}"

    result = test_image('gradient_optimized.png')
    print(f"Testing gradient_optimized.png: {result}")

# Try direct integer search on the best solution
print("\n--- Fine-tuning with integer pixel search ---")
if best_img is not None:
    x_int = (best_img.squeeze(0).permute(1, 2, 0).numpy() * 255).round().astype(np.uint8)

    best_found_mse = best_mse
    improved = True
    rounds = 0

    while improved and rounds < 10:
        improved = False
        rounds += 1

        # Try adjusting random pixels
        for _ in range(10000):
            i, j, c = np.random.randint(256), np.random.randint(256), np.random.randint(3)
            old_val = x_int[i, j, c]

            # Try incrementing or decrementing
            for delta in [-1, 1]:
                new_val = max(0, min(255, old_val + delta))
                if new_val == old_val:
                    continue

                x_int[i, j, c] = new_val

                # Convert to tensor and test
                x_tensor = torch.tensor(x_int, dtype=torch.float32).permute(2, 0, 1).unsqueeze(0) / 255.0
                features = forward_pass(x_tensor)
                mse = ((features - reference) ** 2).mean().item()

                if mse < best_found_mse:
                    best_found_mse = mse
                    improved = True
                    print(f"Round {rounds}: Found improvement MSE={mse:.6f}")
                    break
                else:
                    x_int[i, j, c] = old_val

            if improved:
                break

        if not improved:
            break

    # Save final result
    Image.fromarray(x_int).save('int_optimized.png')
    result = test_image('int_optimized.png')
    print(f"Testing int_optimized.png: {result}")
    print(f"Final MSE: {best_found_mse:.6f}")
