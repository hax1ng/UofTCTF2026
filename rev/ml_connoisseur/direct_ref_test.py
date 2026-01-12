#!/usr/bin/env python3
"""
Try direct interpretations of reference as input image.
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')

# Get reference as flat tensor
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
ref = torch.cat(ref_bufs, dim=0)  # [196608]
print(f"Reference flat: {ref.shape}, range [{ref.min():.4f}, {ref.max():.4f}]")

# Get normalization params
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']

def save_img(tensor, name, normalize='minmax'):
    """Save tensor as image with different normalization methods."""
    t = tensor.clone().float()

    if normalize == 'minmax':
        t = (t - t.min()) / (t.max() - t.min() + 1e-8)
    elif normalize == 'std':
        t = t * std.view(3, 1, 1) + mean.view(3, 1, 1)
        t = t.clamp(0, 1)
    elif normalize == 'sigmoid':
        t = torch.sigmoid(t)
    elif normalize == 'tanh':
        t = (torch.tanh(t) + 1) / 2
    elif normalize == 'clip':
        t = t.clamp(-1, 1)
        t = (t + 1) / 2

    img = (t.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img).save(name)

# Method 1: Direct reshape [196608] -> [3, 256, 256]
print("\nMethod 1: Direct reshape")
ref_img1 = ref.view(3, 256, 256)
for norm in ['minmax', 'sigmoid', 'tanh', 'clip']:
    save_img(ref_img1, f'ref_direct_{norm}.png', norm)
print("  Saved ref_direct_*.png")

# Method 2: Different channel ordering
print("\nMethod 2: Different orderings")
# Maybe the 3 buffers represent channels in different order
for order in [(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)]:
    reordered = torch.stack([ref_bufs[order[i]] for i in range(3)], dim=0)
    reordered = reordered.view(3, 256, 256)
    save_img(reordered, f'ref_order_{order[0]}{order[1]}{order[2]}.png', 'minmax')
print("  Saved ref_order_*.png")

# Method 3: As 64 32x32 RGB patches arranged in 8x8 grid
print("\nMethod 3: As 64 patches (8x8 grid)")
ref_192 = ref.view(192, 32, 32)
# View as [64, 3, 32, 32] and arrange
ref_patches = ref_192.view(64, 3, 32, 32)
# Rearrange to [3, 8, 32, 8, 32] -> [3, 256, 256]
ref_grid = ref_patches.view(8, 8, 3, 32, 32)
ref_grid = ref_grid.permute(2, 0, 3, 1, 4).contiguous().view(3, 256, 256)
save_img(ref_grid, 'ref_patches_8x8.png', 'minmax')
print("  Saved ref_patches_8x8.png")

# Method 4: As [3, 64, 32, 32] rearranged
print("\nMethod 4: As 3 x 64 patches")
ref_3_64 = ref.view(3, 64, 32, 32)
ref_3_64_grid = ref_3_64.view(3, 8, 8, 32, 32)
ref_3_64_grid = ref_3_64_grid.permute(0, 1, 3, 2, 4).contiguous().view(3, 256, 256)
save_img(ref_3_64_grid, 'ref_3x64patches.png', 'minmax')
print("  Saved ref_3x64patches.png")

# Method 5: Use permutation to reorder
print("\nMethod 5: Apply permutation to reference")
perm1 = weights['G0gosqu1d.goGosqUId']
perm2 = weights['G0gosqu1d.GOg0SQUid']

ref_flat = ref.view(3, 65536)
for perm_name, perm in [('perm1', perm1), ('perm2', perm2)]:
    # Scatter (inverse gather)
    result = torch.zeros_like(ref_flat)
    for c in range(3):
        result[c].scatter_(0, perm[c].long(), ref_flat[c])

    result_img = result.view(3, 256, 256)
    save_img(result_img, f'ref_scatter_{perm_name}.png', 'minmax')

print("  Saved ref_scatter_*.png")

# Method 6: XOR the channels
print("\nMethod 6: XOR and other channel ops")
r, g, b = ref.view(3, 65536)
xor_rg = (r.long() ^ g.long()).float()
xor_all = (r.long() ^ g.long() ^ b.long()).float()

combined = torch.stack([r, g, xor_all.view(65536)], dim=0).view(3, 256, 256)
save_img(combined, 'ref_xor_channel.png', 'minmax')
print("  Saved ref_xor_channel.png")

print("\n" + "=" * 60)
print("Now test these images:")
print("  python3 chal.py ref_direct_sigmoid.png")
print("  python3 chal.py ref_patches_8x8.png")
print("  python3 chal.py ref_scatter_perm1.png")
print("=" * 60)
