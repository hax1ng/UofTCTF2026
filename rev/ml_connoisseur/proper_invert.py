#!/usr/bin/env python3
"""
Properly invert the model transformation to find the solution image.
Based on careful analysis of the forward pass.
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

# Get permutation - this is the one used in the gather operation
perm = weights['G0gosqu1d.goGosqUId']  # [3, 65536]

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']  # [3]
std = weights['G0gosqu1d.gog0sqU1d']   # [3]

# Get convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

print("=" * 60)
print("Proper Inversion")
print("=" * 60)

# Forward pass:
# 1. x = input [1, 3, 256, 256]
# 2. x = (x - mean) / std  [normalization]
# 3. x = x.view(1, 3, 65536)  [flatten spatial]
# 4. x = gather(x, dim=2, index=perm)  [apply permutation]
# 5. x = x.view(1, 192, 32, 32)  [reshape to feature size]
# 6. for k in kernels: x = conv2d(x, k)  [apply 32 1x1 convs]
# 7. MSE = ((x - reference) ** 2).mean(dim=(1,2,3))

# Inverse pass:
# 7. Start with reference  [1, 192, 32, 32]
# 6. Apply inverse convolutions
# 5. Reshape to [1, 3, 65536]
# 4. Apply inverse permutation (scatter)
# 3. View as [1, 3, 256, 256]
# 2. Denormalize: x * std + mean
# 1. Result is input image

# Step 6: Compute inverse of convolution product
print("\nComputing inverse of convolution chain...")
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix

inverse_matrix = torch.linalg.inv(forward_matrix)
print(f"Forward matrix det: {torch.linalg.det(forward_matrix):.6f}")

# Apply inverse convolution to reference
ref_flat = reference.view(192, 1024)
inverted = inverse_matrix @ ref_flat  # [192, 1024]
inverted = inverted.view(1, 192, 32, 32)
print(f"After inverse conv: shape={inverted.shape}, range=[{inverted.min():.4f}, {inverted.max():.4f}]")

# Step 5: Reshape to [1, 3, 65536]
# The forward reshape is [1, 3, 65536] -> [1, 192, 32, 32]
# So inverse is [1, 192, 32, 32] -> [1, 3, 65536]
inv_flat = inverted.view(1, 3, 65536)

# Step 4: Apply inverse permutation
# Forward: gather(x, dim=2, index=perm)  -> x_perm[i] = x[perm[i]]
# Inverse: scatter with same index
#   For each i: result[perm[i]] = inv_flat[i]
result = torch.zeros_like(inv_flat)
for c in range(3):
    result[0, c].scatter_(0, perm[c].long(), inv_flat[0, c])

# Step 3: Reshape to [1, 3, 256, 256]
result_img = result.view(1, 3, 256, 256)

# Step 2: Denormalize
result_img = result_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)
print(f"After denormalization: range=[{result_img.min():.4f}, {result_img.max():.4f}]")

# Save and test
result_clamped = result_img.squeeze(0).clamp(0, 1)
img = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img).save('proper_inverse.png')

def test_image(path):
    try:
        result = subprocess.run(['python3', 'chal.py', path], capture_output=True, text=True, timeout=120)
        return result.stdout.strip().split('\n')[-1]
    except Exception as e:
        return f"ERROR: {e}"

print(f"\nTesting proper_inverse.png: {test_image('proper_inverse.png')}")

# Let's verify by running the forward pass on our inverted image
print("\n--- Verification ---")
x = result_img.clone()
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

mse = ((x - reference) ** 2).mean()
print(f"MSE after forward pass: {mse:.10f}")
print(f"Threshold: 0.001")

# Try without clamping
print("\n--- Without clamping (as raw tensor) ---")
# Start fresh
inv_flat2 = inverted.view(1, 3, 65536)
result2 = torch.zeros_like(inv_flat2)
for c in range(3):
    result2[0, c].scatter_(0, perm[c].long(), inv_flat2[0, c])
result_img2 = result2.view(1, 3, 256, 256)
result_img2_denorm = result_img2 * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

# Verify
x2 = result_img2_denorm.clone()
x2 = (x2 - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
x2 = x2.view(1, 3, 65536)
x2 = torch.gather(x2, 2, perm.unsqueeze(0).long())
x2 = x2.view(1, 192, 32, 32)
for k in kernels:
    x2 = F.conv2d(x2, k)

mse2 = ((x2 - reference) ** 2).mean()
print(f"MSE without clamping: {mse2:.10f}")

# Also try the other interpretation: maybe the reshape is different
print("\n--- Alternative reshape interpretation ---")
# What if [1, 3, 256, 256] -> [1, 192, 32, 32] is done via patches?
# [1, 3, 8, 32, 8, 32] -> [1, 3*8*8, 32, 32] = [1, 192, 32, 32]

# Inverse: [1, 192, 32, 32] -> [1, 3*8*8, 32, 32] -> [1, 3, 8, 32, 8, 32] -> [1, 3, 256, 256]
inv_alt = inverted.view(1, 3, 64, 32, 32)  # [1, 3, 8*8, 32, 32]
inv_alt = inv_alt.view(1, 3, 8, 8, 32, 32)
inv_alt = inv_alt.permute(0, 1, 2, 4, 3, 5).contiguous()  # [1, 3, 8, 32, 8, 32]
inv_alt = inv_alt.view(1, 3, 256, 256)

# Apply inverse permutation
inv_alt_flat = inv_alt.view(1, 3, 65536)
result3 = torch.zeros_like(inv_alt_flat)
for c in range(3):
    result3[0, c].scatter_(0, perm[c].long(), inv_alt_flat[0, c])
result_img3 = result3.view(1, 3, 256, 256)
result_img3_denorm = result_img3 * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

# Verify
x3 = result_img3_denorm.clone()
x3 = (x3 - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
x3 = x3.view(1, 3, 65536)
x3 = torch.gather(x3, 2, perm.unsqueeze(0).long())
# Now need to patch-ify
x3_patches = x3.view(1, 3, 256, 256)
x3_patches = x3_patches.view(1, 3, 8, 32, 8, 32)
x3_patches = x3_patches.permute(0, 1, 2, 4, 3, 5).contiguous()
x3_patches = x3_patches.view(1, 192, 32, 32)
for k in kernels:
    x3_patches = F.conv2d(x3_patches, k)

mse3 = ((x3_patches - reference) ** 2).mean()
print(f"MSE with patch reshape: {mse3:.10f}")

# Save the best result
result3_clamped = result_img3_denorm.squeeze(0).clamp(0, 1)
img3 = (result3_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img3).save('proper_inverse_patch.png')
print(f"\nTesting proper_inverse_patch.png: {test_image('proper_inverse_patch.png')}")
