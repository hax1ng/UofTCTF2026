#!/usr/bin/env python3
"""
Trace a known input through the model to understand the transformation.
"""

import torch
import torch.nn.functional as F
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')

# Get reference
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

# Get permutation
perm1 = weights['G0gosqu1d.goGosqUId']
perm2 = weights['G0gosqu1d.GOg0SQUid']

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']  # [3]
std = weights['G0gosqu1d.gog0sqU1d']   # [3]

# Get convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

print("=" * 60)
print("Forward pass simulation")
print("=" * 60)

# Load an example image
img = Image.open('examples/0.png').convert('RGB').resize((256, 256))
img_tensor = torch.tensor(np.array(img)).float() / 255.0
img_tensor = img_tensor.permute(2, 0, 1).unsqueeze(0)  # [1, 3, 256, 256]

print(f"Input image shape: {img_tensor.shape}")
print(f"Input range: [{img_tensor.min():.4f}, {img_tensor.max():.4f}]")

# Step 1: Normalize
x = img_tensor.clone()
x = (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)
print(f"\nAfter normalization: shape={x.shape}, range=[{x.min():.4f}, {x.max():.4f}]")

# Step 2: Apply permutation via gather
# Flatten to [1, 3, 65536]
x_flat = x.view(1, 3, 65536)
print(f"Flattened: shape={x_flat.shape}")

# Apply permutation - which permutation? perm1 or perm2?
# gather(x_flat, dim=2, index=perm)
perm1_expanded = perm1.unsqueeze(0)  # [1, 3, 65536]
x_perm = torch.gather(x_flat, 2, perm1_expanded.long())
print(f"After gather with perm1: shape={x_perm.shape}, range=[{x_perm.min():.4f}, {x_perm.max():.4f}]")

# Step 3: Reshape to [1, 192, 32, 32]
# How? 3 * 65536 = 196608 = 192 * 1024 = 192 * 32 * 32
# Option A: [1, 3, 65536] -> [1, 192, 32, 32] via some interleaving
# Need to understand how 3 channels become 192

# Looking at the code, maybe the patch-ify happens first
# Let's try: [1, 3, 256, 256] -> [1, 3, 8, 32, 8, 32] -> [1, 3*8*8, 32, 32] = [1, 192, 32, 32]
x_patches = x.view(1, 3, 8, 32, 8, 32)
x_patches = x_patches.permute(0, 1, 2, 4, 3, 5).contiguous()  # [1, 3, 8, 8, 32, 32]
x_patches = x_patches.view(1, 192, 32, 32)
print(f"Patch-ified: shape={x_patches.shape}, range=[{x_patches.min():.4f}, {x_patches.max():.4f}]")

# Step 4: Apply convolutions (in sequence)
y = x_patches
for i, k in enumerate(kernels):
    y = F.conv2d(y, k)
    if i == 0 or i == len(kernels) - 1:
        print(f"After conv {i}: shape={y.shape}, range=[{y.min():.4f}, {y.max():.4f}]")

print(f"\nFinal features: shape={y.shape}, range=[{y.min():.4f}, {y.max():.4f}]")
print(f"Reference: shape={reference.shape}, range=[{reference.min():.4f}, {reference.max():.4f}]")

# Compute MSE
mse = ((y - reference) ** 2).mean()
print(f"\nMSE with reference: {mse:.6f}")

# Now let's trace the actual permutation step from the code
# The gather is applied AFTER patchifying, not before
print("\n" + "=" * 60)
print("Alternative: Permutation after patchifying")
print("=" * 60)

# Start with normalized image
x = (img_tensor - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)

# Patchify first
x_patches = x.view(1, 3, 8, 32, 8, 32)
x_patches = x_patches.permute(0, 1, 2, 4, 3, 5).contiguous()  # [1, 3, 8, 8, 32, 32]
x_flat = x_patches.view(1, 192, 1024)  # [1, 192, 32*32]

# Try applying permutation here
# But wait, the permutation is [3, 65536] not [192, 1024]...

# Let me re-think: the permutation is applied to the flattened [3, 65536] input
# and then reshaped to [192, 32, 32]

print("\n" + "=" * 60)
print("Checking forward: norm -> perm -> reshape -> conv")
print("=" * 60)

# Normalize
x = (img_tensor - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)

# Flatten per channel
x_flat = x.view(1, 3, 65536)

# Apply permutation (gather)
x_perm = torch.gather(x_flat, 2, perm1.unsqueeze(0).long())

# Reshape to [1, 192, 32, 32]
x_reshape = x_perm.view(1, 192, 32, 32)
print(f"After perm+reshape: shape={x_reshape.shape}, range=[{x_reshape.min():.4f}, {x_reshape.max():.4f}]")

# Apply convolutions
y = x_reshape
for k in kernels:
    y = F.conv2d(y, k)

print(f"After all convs: shape={y.shape}, range=[{y.min():.4f}, {y.max():.4f}]")

mse = ((y - reference) ** 2).mean()
print(f"MSE with reference: {mse:.6f}")

# Try with perm2
print("\n--- Using perm2 instead ---")
x_perm2 = torch.gather(x_flat, 2, perm2.unsqueeze(0).long())
x_reshape2 = x_perm2.view(1, 192, 32, 32)
y2 = x_reshape2
for k in kernels:
    y2 = F.conv2d(y2, k)
print(f"After all convs: shape={y2.shape}, range=[{y2.min():.4f}, {y2.max():.4f}]")
mse2 = ((y2 - reference) ** 2).mean()
print(f"MSE with reference: {mse2:.6f}")

# Test without permutation
print("\n--- Without permutation ---")
x_no_perm = x_flat.view(1, 192, 32, 32)
y3 = x_no_perm
for k in kernels:
    y3 = F.conv2d(y3, k)
print(f"After all convs: shape={y3.shape}, range=[{y3.min():.4f}, {y3.max():.4f}]")
mse3 = ((y3 - reference) ** 2).mean()
print(f"MSE with reference: {mse3:.6f}")
