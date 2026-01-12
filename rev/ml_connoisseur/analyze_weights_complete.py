#!/usr/bin/env python3
"""
Complete analysis of all weight buffers.
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')

print("=" * 70)
print("Complete Weight Analysis")
print("=" * 70)

# Sort by size (largest first)
items = sorted(weights.items(), key=lambda x: x[1].numel(), reverse=True)

for name, tensor in items:
    numel = tensor.numel()
    shape = tensor.shape
    dtype = tensor.dtype

    # Statistics
    if tensor.dtype in [torch.float32, torch.float64]:
        stats = f"range [{tensor.min():.4f}, {tensor.max():.4f}], mean={tensor.mean():.4f}"
    elif tensor.dtype in [torch.int64, torch.int32]:
        stats = f"range [{tensor.min()}, {tensor.max()}]"
    else:
        stats = ""

    print(f"\n{name}:")
    print(f"  Shape: {shape}, Elements: {numel}, Dtype: {dtype}")
    print(f"  {stats}")

    # Special analysis for interesting tensors
    if numel == 3 * 256 * 256:
        print(f"  *** Could be a single RGB image! ***")
        # Try to interpret as image
        img_arr = tensor.view(3, 256, 256)
        if img_arr.dtype == torch.float32:
            # Normalize to [0, 1]
            img_arr = (img_arr - img_arr.min()) / (img_arr.max() - img_arr.min() + 1e-8)
            img_arr = (img_arr.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
            Image.fromarray(img_arr).save(f'weight_image_{name.replace(".", "_")}.png')
            print(f"  Saved as weight_image_{name.replace('.', '_')}.png")

    elif numel % (3 * 256 * 256) == 0:
        n_images = numel // (3 * 256 * 256)
        print(f"  *** Could be {n_images} RGB images! ***")

    elif numel == 196608:  # Same as input/output
        print(f"  *** Same size as input/output (196608) ***")
        # Could be a flattened image or feature map

print("\n" + "=" * 70)
print("Looking for hidden image patterns")
print("=" * 70)

# Check if any combination of weights could form an image
# The correct input image might be encoded across multiple buffers

# Try concatenating the three reference buffers as an image
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
ref_cat = torch.cat(ref_bufs, dim=0)  # [196608]
print(f"\nConcatenated reference buffers: {ref_cat.shape}")

# View as [3, 256, 256]
ref_as_img = ref_cat.view(3, 256, 256)
# Normalize to [0, 1]
ref_norm = (ref_as_img - ref_as_img.min()) / (ref_as_img.max() - ref_as_img.min())
img_arr = (ref_norm.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
Image.fromarray(img_arr).save('ref_as_image_normalized.png')
print("Saved ref_as_image_normalized.png")

# Try different channel orderings
for order in [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]]:
    ref_reord = ref_as_img[order]
    ref_norm = (ref_reord - ref_reord.min()) / (ref_reord.max() - ref_reord.min())
    img_arr = (ref_norm.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    order_str = ''.join(map(str, order))
    Image.fromarray(img_arr).save(f'ref_as_image_order{order_str}.png')
print("Saved different channel orderings")

# Check if applying inverse permutation gives a recognizable image
perm1 = weights['G0gosqu1d.goGosqUId']  # [3, 65536]
perm2 = weights['G0gosqu1d.GOg0SQUid']  # [3, 65536]

# Apply perm1 to reference (as if it were an image)
ref_flat = ref_as_img.view(3, 65536)
unperm1 = torch.zeros_like(ref_flat)
unperm2 = torch.zeros_like(ref_flat)

for c in range(3):
    for i in range(65536):
        idx1 = perm1[c, i].item()
        idx2 = perm2[c, i].item()
        if 0 <= idx1 < 65536:
            unperm1[c, i] = ref_flat[c, idx1]
        if 0 <= idx2 < 65536:
            unperm2[c, i] = ref_flat[c, idx2]

for name, data in [('unperm1', unperm1), ('unperm2', unperm2)]:
    data_img = data.view(3, 256, 256)
    data_norm = (data_img - data_img.min()) / (data_img.max() - data_img.min())
    img_arr = (data_norm.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img_arr).save(f'ref_{name}.png')
print("Saved unpermuted versions")

print("\n" + "=" * 70)
print("Analyzing template structure more carefully")
print("=" * 70)

templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)

# Check if templates have any structure beyond noise
for i in range(5):
    t = templates[i]
    print(f"\nTemplate {i}:")
    print(f"  Per-channel mean: {[f'{t[c].mean():.6f}' for c in range(3)]}")
    print(f"  Per-channel std:  {[f'{t[c].std():.6f}' for c in range(3)]}")
    print(f"  Per-channel min:  {[f'{t[c].min():.6f}' for c in range(3)]}")
    print(f"  Per-channel max:  {[f'{t[c].max():.6f}' for c in range(3)]}")

# Check correlation between templates
corr_01 = torch.corrcoef(torch.stack([templates[0].flatten(), templates[1].flatten()]))[0, 1].item()
corr_05 = torch.corrcoef(torch.stack([templates[0].flatten(), templates[5].flatten()]))[0, 1].item()
print(f"\nCorrelation between template 0 and 1: {corr_01:.4f}")
print(f"Correlation between template 0 and 5: {corr_05:.4f}")

# Check if any template produces low MSE with reference (in pixel space)
print("\n" + "=" * 70)
print("MSE between templates and reference (pixel interpretation)")
print("=" * 70)

ref_flat_check = ref_cat.view(3, 65536)
for i in range(10):
    t_flat = templates[i].view(3, 65536)
    mse = ((t_flat - ref_flat_check) ** 2).mean().item()
    print(f"Template {i} vs reference: MSE = {mse:.6f}")

print("\n" + "=" * 70)
print("Checking for any exact matches or patterns")
print("=" * 70)

# Check if any buffer values appear as magic numbers
for name, tensor in weights.items():
    if tensor.numel() == 1:
        val = tensor.item()
        print(f"{name} = {val}")
