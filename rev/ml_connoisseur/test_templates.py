#!/usr/bin/env python3
"""
Test if any of the 120 templates in weights produces MSE < 0.001.
"""

import torch
import numpy as np
import sys
sys.path.insert(0, '/home/kali/Downloads/UofTCTF2026/rev/ml_connoisseur')
import model as model_obf
from PIL import Image

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Find entry class
entry_class = None
for name in dir(model_obf):
    obj = getattr(model_obf, name)
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        break

print(f"Found entry class: {entry_class.__name__}")

# Load model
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
    feature_output = output.clone()

model.G0gosqu1d.register_forward_hook(hook_feature)

# Get templates (120 images stored in weights)
# They're stored as big buffer of shape [23592960] = 120 * 3 * 256 * 256
template_keys = sorted([k for k in weights.keys() if 'G0gosqu1d.gOg0squ1D' in k or 'G0gosqu1d.gOgOSqu1D' in k])
print(f"Template keys found: {len(template_keys)}")
for k in template_keys[:5]:
    print(f"  {k}: {weights[k].shape}")

# Check all the large buffers that could be templates
large_buffers = [(k, weights[k]) for k in weights.keys() if weights[k].numel() >= 196608]  # 3*256*256
print(f"\nLarge buffers (>= 196608 elements):")
for k, v in large_buffers:
    print(f"  {k}: {v.shape}, numel={v.numel()}")

# The 120 templates are likely in the large buffer
# 23592960 / 196608 = 120
for k, v in large_buffers:
    if v.numel() == 23592960:  # 120 * 3 * 256 * 256
        print(f"\nFound 120 templates in {k}")
        templates = v.view(120, 3, 256, 256)

        # Test each template
        print("\nTesting templates as input...")
        best_mse = float('inf')
        best_idx = -1

        for i in range(120):
            template = templates[i:i+1].clone()

            # Run through model
            with torch.no_grad():
                output = model(template)

            mse = ((feature_output - reference) ** 2).mean().item()

            if mse < best_mse:
                best_mse = mse
                best_idx = i
                print(f"Template {i}: MSE={mse:.6f}, output={output.item():.4f} {'<-- BEST' if mse < 0.01 else ''}")

            if mse < 0.001:
                print(f"\n*** SUCCESS! Template {i} produces MSE < 0.001 ***")
                # Save as image
                img_np = (template.squeeze(0).clamp(0, 1).permute(1, 2, 0).numpy() * 255).astype(np.uint8)
                Image.fromarray(img_np).save(f'winning_template_{i}.png')
                print(f"Saved to winning_template_{i}.png")
                break

        print(f"\nBest template: {best_idx} with MSE={best_mse:.6f}")
        break

# Also test a random image for comparison
print("\n=== Testing random image for comparison ===")
random_img = torch.rand(1, 3, 256, 256)
with torch.no_grad():
    output = model(random_img)
random_mse = ((feature_output - reference) ** 2).mean().item()
print(f"Random image: MSE={random_mse:.6f}, output={output.item():.4f}")

# Test examples/0.png
print("\n=== Testing examples/0.png ===")
img = Image.open('examples/0.png').convert('RGB')
img = img.resize((256, 256), Image.BILINEAR)
arr = np.array(img, dtype=np.float32) / 255.0
tensor = torch.from_numpy(arr).permute(2, 0, 1).contiguous().unsqueeze(0)

with torch.no_grad():
    output = model(tensor)
example_mse = ((feature_output - reference) ** 2).mean().item()
print(f"examples/0.png: MSE={example_mse:.6f}, output={output.item():.4f}")
