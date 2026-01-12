#!/usr/bin/env python3
"""
Look for any template that's different from the others.
"""

import torch
import numpy as np
from PIL import Image

weights = torch.load('weights.pt', map_location='cpu')
templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)

print("Analyzing all 120 templates for anomalies...")

stats = []
for i in range(120):
    t = templates[i]
    mean = t.mean().item()
    std = t.std().item()
    min_val = t.min().item()
    max_val = t.max().item()
    stats.append({
        'idx': i,
        'mean': mean,
        'std': std,
        'min': min_val,
        'max': max_val,
        'range': max_val - min_val
    })

# Sort by std (variance) to find outliers
by_std = sorted(stats, key=lambda x: x['std'])
print("\nTemplates with lowest std (most uniform):")
for s in by_std[:5]:
    print(f"  Template {s['idx']}: std={s['std']:.6f}, mean={s['mean']:.6f}")

print("\nTemplates with highest std (most varied):")
for s in by_std[-5:]:
    print(f"  Template {s['idx']}: std={s['std']:.6f}, mean={s['mean']:.6f}")

# Check for outliers in mean
by_mean = sorted(stats, key=lambda x: abs(x['mean']))
print("\nTemplates with highest absolute mean (most biased):")
for s in by_mean[-5:]:
    print(f"  Template {s['idx']}: mean={s['mean']:.6f}")

# Check pairwise correlation
print("\nChecking for unique templates...")
unique_found = []
for i in range(120):
    # Compare to all other templates
    t_i = templates[i].flatten()
    max_corr = -1
    max_j = -1
    for j in range(120):
        if i != j:
            t_j = templates[j].flatten()
            corr = torch.corrcoef(torch.stack([t_i, t_j]))[0, 1].item()
            if corr > max_corr:
                max_corr = corr
                max_j = j

    if max_corr < 0.1:  # Relatively uncorrelated
        unique_found.append((i, max_corr, max_j))

if unique_found:
    print(f"Found {len(unique_found)} relatively unique templates:")
    for idx, corr, best_match in unique_found[:10]:
        print(f"  Template {idx}: max correlation = {corr:.4f} (with template {best_match})")
else:
    print("No uniquely different templates found")

# Save the most "extreme" templates
print("\nSaving extreme templates...")
extreme_indices = [
    by_std[0]['idx'],  # Lowest std
    by_std[-1]['idx'],  # Highest std
    by_mean[-1]['idx'],  # Highest abs mean
]

for idx in set(extreme_indices):
    t = templates[idx]
    t_norm = (t - t.min()) / (t.max() - t.min() + 1e-8)
    img = (t_norm.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
    Image.fromarray(img).save(f'template_extreme_{idx}.png')
    print(f"  Saved template_extreme_{idx}.png")

# Also check if any template has structure (not just noise)
# by computing autocorrelation
print("\nChecking for structured templates (high autocorrelation)...")
for i in range(min(10, 120)):
    t = templates[i]
    # Simple structure test: compare adjacent pixels
    h_diff = (t[:, :, 1:] - t[:, :, :-1]).abs().mean().item()
    v_diff = (t[:, 1:, :] - t[:, :-1, :]).abs().mean().item()
    print(f"  Template {i}: h_diff={h_diff:.6f}, v_diff={v_diff:.6f}")

# Check if any template matches the reference directly
print("\n" + "=" * 60)
print("Checking if any template matches reference in feature space")
print("=" * 60)

ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0)

# For each template, compute MSE to reference (treating both as flat vectors)
for i in range(min(20, 120)):
    t_flat = templates[i].flatten()
    # Reference has different shape, so this is just a sanity check
    mse = ((t_flat[:len(reference)] - reference[:len(t_flat)]) ** 2).mean().item()
    print(f"  Template {i} vs reference: MSE = {mse:.6f}")
