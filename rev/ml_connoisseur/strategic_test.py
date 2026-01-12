#!/usr/bin/env python3
"""
Test the model with strategic inputs to understand MSE landscape.
"""

import torch
import numpy as np
import sys
sys.path.insert(0, '/home/kali/Downloads/UofTCTF2026/rev/ml_connoisseur')
import model as model_obf
from PIL import Image

# Load weights and model
weights = torch.load('weights.pt', map_location='cpu')

entry_class = None
for name in dir(model_obf):
    obj = getattr(model_obf, name)
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        break

model = entry_class()
model.load_state_dict(weights)
model.eval()

# Hook for features
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

feature_output = None
def hook_feature(module, input, output):
    global feature_output
    feature_output = output.clone()

model.G0gosqu1d.register_forward_hook(hook_feature)

def test_image(tensor, name):
    global feature_output
    with torch.no_grad():
        output = model(tensor)
    mse = ((feature_output - reference) ** 2).mean().item()
    print(f"{name}: output={output.item():.4f}, MSE={mse:.6f}")
    return mse, output.item()

print("=== Testing strategic inputs ===\n")

# Test 1: Computed inverse solution
print("1. Computed inverse solution...")
perm1 = weights['G0gosqu1d.goGosqUId']
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys]

forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)

ref_flat = reference.view(192, 1024)
pre_conv = inverse_matrix @ ref_flat
pre_conv_reshaped = pre_conv.view(1, 3, 65536)
solution_perm = torch.zeros_like(pre_conv_reshaped)
for c in range(3):
    solution_perm[0, c].scatter_(0, perm1[c].long(), pre_conv_reshaped[0, c])
solution_img = solution_perm.view(1, 3, 256, 256)
solution = solution_img * std.view(1, 3, 1, 1) + mean.view(1, 3, 1, 1)

test_image(solution, "Unclamped inverse")
test_image(solution.clamp(0, 1), "Clamped inverse [0,1]")

# Test 2: Constant images
print("\n2. Constant images...")
for val in [0.0, 0.25, 0.45, 0.5, 0.75, 1.0]:
    tensor = torch.full((1, 3, 256, 256), val)
    test_image(tensor, f"Constant {val}")

# Test 3: Example images
print("\n3. Example images...")
for i in range(min(5, len([f for f in __import__('os').listdir('examples') if f.endswith('.png')]))):
    img = Image.open(f'examples/{i}.png').convert('RGB')
    img = img.resize((256, 256), Image.BILINEAR)
    arr = np.array(img, dtype=np.float32) / 255.0
    tensor = torch.from_numpy(arr).permute(2, 0, 1).contiguous().unsqueeze(0)
    test_image(tensor, f"examples/{i}.png")

# Test 4: Random images
print("\n4. Random images...")
for seed in range(5):
    torch.manual_seed(seed)
    tensor = torch.rand(1, 3, 256, 256)
    test_image(tensor, f"Random seed={seed}")

# Test 5: Templates (first 5)
print("\n5. Templates...")
templates = weights['G0gosqu1d.GoGosqU1d'].view(120, 3, 256, 256)
for i in range(5):
    # Templates are in weird range, normalize first
    t = templates[i:i+1]
    # Shift to [0,1]
    t_norm = (t - t.min()) / (t.max() - t.min())
    test_image(t_norm, f"Template {i} (normalized)")

# Test 6: Perturbations of inverse solution
print("\n6. Perturbations of inverse solution...")
base = solution.clamp(0, 1)
for noise_level in [0.001, 0.01, 0.05, 0.1]:
    torch.manual_seed(42)
    noise = torch.randn_like(base) * noise_level
    perturbed = (base + noise).clamp(0, 1)
    test_image(perturbed, f"Inverse + noise({noise_level})")

print("\n=== Analysis complete ===")
