#!/usr/bin/env python3
"""
Try to directly invert the transformation from reference to input.
Hypothesis: input [3,256,256] -> reshape -> conv chain -> output [192,32,32]
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')

# Get reference
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(192, 32, 32)
print(f"Reference shape: {reference.shape}")

# Get convolution kernels
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)

print(f"Found {len(conv_keys)} convolution kernels")

# Load all 32 kernels
kernels = []
for key in conv_keys:
    k = weights[key]
    if k.shape == torch.Size([192, 192, 1, 1]):
        kernels.append(k.squeeze())  # [192, 192]
print(f"Loaded {len(kernels)} 192x192 kernels")

# Get permutations
perm1 = weights['G0gosqu1d.goGosqUId']  # [3, 65536]
perm2 = weights['G0gosqu1d.GOg0SQUid']  # [3, 65536]

# Get normalization
mean = weights['G0gosqu1d.g0G0sQU1d']  # [3]
std = weights['G0gosqu1d.gog0sqU1d']   # [3]

print(f"\nMean: {mean}")
print(f"Std: {std}")

# Strategy: The transformation might be:
# 1. Normalize input: (input - mean) / std
# 2. Reshape to [192, 32, 32] using permutation
# 3. Apply convolution chain
# 4. Output

# To invert:
# 1. Apply inverse convolution chain to reference
# 2. Reshape to [3, 256, 256] using inverse permutation
# 3. Denormalize: x * std + mean

print("\n" + "=" * 60)
print("Approach 1: Sequential convolution inverse")
print("=" * 60)

# Compute product of all convolutions (forward direction)
forward_prod = torch.eye(192, dtype=torch.float32)
for k in kernels:
    forward_prod = k.float() @ forward_prod

# Inverse
try:
    inv_prod = torch.linalg.inv(forward_prod)
    print(f"Forward product rank: {torch.linalg.matrix_rank(forward_prod)}")
    print("Inverse computed successfully")

    # Apply inverse to reference
    ref_spatial = reference.view(192, 32*32)  # [192, 1024]
    inverted_features = inv_prod @ ref_spatial  # [192, 1024]
    print(f"Inverted features range: [{inverted_features.min():.4f}, {inverted_features.max():.4f}]")

    # Now reshape from [192, 32, 32] to [3, 256, 256]
    # 192 = 64 * 3, so maybe: [3, 64, 32, 32]
    # But 64 * 32 * 32 = 65536 = 256 * 256, so this works!

    # Reshape: [192, 32, 32] -> [3, 64, 32, 32] -> [3, 256, 256]
    # How? 64 patches of 32x32 arranged in 8x8 grid = 256x256

    inverted_3d = inverted_features.view(192, 32, 32)

    # Try: [192, 32, 32] = [3, 64, 32, 32] -> [3, 8, 8, 32, 32] -> [3, 256, 256]
    # 3 channels, 8x8 = 64 patches, each 32x32
    reshaped = inverted_3d.view(3, 64, 32, 32)
    reshaped = reshaped.view(3, 8, 8, 32, 32)
    # Rearrange to [3, 8*32, 8*32] = [3, 256, 256]
    result = reshaped.permute(0, 1, 3, 2, 4).contiguous().view(3, 256, 256)

    print(f"Result shape: {result.shape}")
    print(f"Result range: [{result.min():.4f}, {result.max():.4f}]")

    # Denormalize
    result_denorm = result * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_clamped = result_denorm.clamp(0, 1)

    img_arr = (result_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_arr).save('inverted_approach1.png')
    print("Saved: inverted_approach1.png")

except Exception as e:
    print(f"Error: {e}")

print("\n" + "=" * 60)
print("Approach 2: Different reshape order")
print("=" * 60)

try:
    # Alternative reshaping
    inverted_3d = inverted_features.view(192, 32, 32)

    # Try [192, 32, 32] = [3, 8, 8, 32, 32] differently
    # Maybe: [64, 3, 32, 32] -> rearrange
    alt_view = inverted_3d.view(64, 3, 32, 32)

    # 64 patches of 3x32x32, arrange in 8x8 grid
    alt_view = alt_view.view(8, 8, 3, 32, 32)
    result2 = alt_view.permute(2, 0, 3, 1, 4).contiguous().view(3, 256, 256)

    result2_denorm = result2 * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result2_clamped = result2_denorm.clamp(0, 1)

    img_arr = (result2_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_arr).save('inverted_approach2.png')
    print("Saved: inverted_approach2.png")

except Exception as e:
    print(f"Error: {e}")

print("\n" + "=" * 60)
print("Approach 3: Apply permutation after reshape")
print("=" * 60)

try:
    # First reshape, then apply inverse permutation
    result_flat = result.view(3, 65536)

    # Apply inverse permutation using perm2 (gather at perm2 indices)
    result_unperm = torch.gather(result_flat, 1, perm2.long())
    result_unperm_img = result_unperm.view(3, 256, 256)

    result_unperm_denorm = result_unperm_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_unperm_clamped = result_unperm_denorm.clamp(0, 1)

    img_arr = (result_unperm_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_arr).save('inverted_approach3_perm2.png')
    print("Saved: inverted_approach3_perm2.png")

    # Try with perm1
    result_unperm1 = torch.gather(result_flat, 1, perm1.long())
    result_unperm1_img = result_unperm1.view(3, 256, 256)

    result_unperm1_denorm = result_unperm1_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
    result_unperm1_clamped = result_unperm1_denorm.clamp(0, 1)

    img_arr = (result_unperm1_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_arr).save('inverted_approach3_perm1.png')
    print("Saved: inverted_approach3_perm1.png")

except Exception as e:
    print(f"Error: {e}")

print("\n" + "=" * 60)
print("Approach 4: Direct reference -> image via permutation")
print("=" * 60)

# What if the transformation is simpler:
# 1. Input [3, 256, 256] normalized
# 2. Permute each channel using perm buffer
# 3. Result is features [192, 32, 32] (reinterpreted)

try:
    # Treat reference as [3, 256, 256] directly
    ref_as_image = reference.view(3, 256, 256)

    # Apply inverse permutation (scatter)
    for perm_name, perm in [('perm1', perm1), ('perm2', perm2)]:
        unperm = torch.zeros(3, 65536)
        for c in range(3):
            for i in range(65536):
                target_idx = perm[c, i].item()
                if 0 <= target_idx < 65536:
                    unperm[c, target_idx] = ref_as_image.view(3, 65536)[c, i]

        unperm_img = unperm.view(3, 256, 256)
        unperm_denorm = unperm_img * std.view(3, 1, 1) + mean.view(3, 1, 1)
        unperm_clamped = unperm_denorm.clamp(0, 1)

        img_arr = (unperm_clamped.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
        Image.fromarray(img_arr).save(f'inverted_scatter_{perm_name}.png')
        print(f"Saved: inverted_scatter_{perm_name}.png")

except Exception as e:
    print(f"Error: {e}")

print("\nGenerated images ready for testing")
