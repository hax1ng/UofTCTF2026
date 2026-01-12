#!/usr/bin/env python3
"""
Analyze the relationship between input and features by running test inputs.
"""

import torch
import numpy as np
from PIL import Image
import sys
import importlib.util

# Load model
spec = importlib.util.spec_from_file_location("model", "model.py")
model_module = importlib.util.module_from_spec(spec)

# Find entry class by loading first
sys.path.insert(0, '.')

# We need to exec model.py to get access to classes
with open('model.py', 'r') as f:
    model_code = f.read()

# Create namespace for model
model_ns = {}
exec(compile(model_code, 'model.py', 'exec'), model_ns)

# Find entry class
entry_class = None
for name, obj in model_ns['__dict__'].items() if hasattr(model_ns, '__dict__') else model_ns.items():
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        print(f"Found entry class: {name}")
        break

if entry_class is None:
    print("Could not find entry class, searching in values...")
    for key, val in model_ns.items():
        if isinstance(val, type) and hasattr(val, '__entry__') and val.__entry__ is True:
            entry_class = val
            print(f"Found entry class: {key}")
            break

if entry_class is None:
    print("ERROR: Could not find entry class")
    sys.exit(1)

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Create model
model = entry_class()
model.load_state_dict(weights)
model.eval()

print("\n" + "=" * 60)
print("Model loaded successfully")
print("=" * 60)

# Get reference
ref = model.G0gosqu1d.get_ref()
print(f"Reference shape: {ref.shape}")
print(f"Reference range: [{ref.min():.4f}, {ref.max():.4f}]")

# Create test input
def create_input(img_path):
    img = Image.open(img_path).convert('RGB')
    img = img.resize((256, 256), Image.BILINEAR)
    arr = np.array(img, dtype=np.float32) / 255.0
    tensor = torch.from_numpy(arr).permute(2, 0, 1).contiguous()
    return tensor.unsqueeze(0)

# Test with example images
print("\n" + "=" * 60)
print("Testing feature extraction")
print("=" * 60)

for i in range(10):
    img_path = f'examples/{i}.png'
    try:
        input_tensor = create_input(img_path)

        # Get features (not full forward pass)
        with torch.no_grad():
            features = model.G0gosqu1d(input_tensor)

        mse = ((features - ref) ** 2).mean().item()
        print(f"Example {i}: MSE = {mse:.6f}")
    except Exception as e:
        print(f"Example {i}: Error - {e}")
        break

print("\n" + "=" * 60)
print("Testing with generated images")
print("=" * 60)

for img_path in ['solution_direct.png', 'solution_perm1_gather.png', 'solution_conv_inverse.png']:
    try:
        input_tensor = create_input(img_path)

        with torch.no_grad():
            features = model.G0gosqu1d(input_tensor)

        mse = ((features - ref) ** 2).mean().item()
        print(f"{img_path}: MSE = {mse:.6f}")
    except Exception as e:
        print(f"{img_path}: Error - {e}")
        break

print("\n" + "=" * 60)
print("Analyzing feature extractor structure")
print("=" * 60)

# Analyze the feature extractor
fe = model.G0gosqu1d
print(f"Feature extractor class: {type(fe)}")
print(f"Feature extractor modules: {list(fe._modules.keys()) if hasattr(fe, '_modules') else 'N/A'}")
print(f"Feature extractor buffers: {list(fe._buffers.keys()) if hasattr(fe, '_buffers') else 'N/A'}")
print(f"Feature extractor parameters: {list(fe._parameters.keys()) if hasattr(fe, '_parameters') else 'N/A'}")

# Check for any interesting attributes
for attr in dir(fe):
    if not attr.startswith('_'):
        val = getattr(fe, attr)
        if isinstance(val, torch.Tensor):
            print(f"  {attr}: {val.shape}")
