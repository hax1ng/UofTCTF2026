#!/usr/bin/env python3
"""
Find the correct forward pass by testing different interpretations.
"""

import torch
import torch.nn.functional as F
import numpy as np
import sys
sys.path.insert(0, '/home/kali/Downloads/UofTCTF2026/rev/ml_connoisseur')
import model as model_obf
from PIL import Image

# Load weights
weights = torch.load('weights.pt', map_location='cpu')

# Find and load model
entry_class = None
for name in dir(model_obf):
    obj = getattr(model_obf, name)
    if isinstance(obj, type) and hasattr(obj, '__entry__') and obj.__entry__ is True:
        entry_class = obj
        break

model = entry_class()
model.load_state_dict(weights)
model.eval()

# Capture feature output
feature_output = None
def hook_feature(module, input, output):
    global feature_output
    feature_output = output.clone()

model.G0gosqu1d.register_forward_hook(hook_feature)

# Get params
ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)
perm1 = weights['G0gosqu1d.goGosqUId']
perm2 = weights['G0gosqu1d.GOg0SQUid']
mean = weights['G0gosqu1d.g0G0sQU1d']
std = weights['G0gosqu1d.gog0sqU1d']
conv_keys = sorted([k for k in weights.keys() if 'GOg0sqU1d' in k and k.count('.') == 2],
                   key=lambda x: int(x.split('.')[-1]) if x.split('.')[-1].isdigit() else 0)
kernels = [weights[k] for k in conv_keys if weights[k].shape == torch.Size([192, 192, 1, 1])]

# Test image
img = Image.open('examples/0.png').convert('RGB')
img = img.resize((256, 256), Image.BILINEAR)
arr = np.array(img, dtype=np.float32) / 255.0
input_tensor = torch.from_numpy(arr).permute(2, 0, 1).contiguous().unsqueeze(0)

# Run through actual model first
with torch.no_grad():
    _ = model(input_tensor)
actual_features = feature_output.clone()

print(f"Input shape: {input_tensor.shape}")
print(f"Actual features shape: {actual_features.shape}")
print(f"Actual features range: [{actual_features.min():.4f}, {actual_features.max():.4f}]")

# Now try different simulated forward passes
def try_forward(description, operations):
    """Try a sequence of operations and compare to actual."""
    x = input_tensor.clone()
    for op_name, op_fn in operations:
        x = op_fn(x)
        # print(f"  After {op_name}: shape={x.shape}, range=[{x.min():.4f}, {x.max():.4f}]")

    mse = ((x - actual_features) ** 2).mean().item()
    print(f"{description}: MSE={mse:.6f}")
    return mse

print("\n=== Testing different forward pass interpretations ===\n")

# Interpretation 1: norm -> flatten -> perm -> reshape -> conv
ops1 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("flatten", lambda x: x.view(1, 3, 65536)),
    ("perm1", lambda x: torch.gather(x, 2, perm1.unsqueeze(0).long())),
    ("reshape", lambda x: x.view(1, 192, 32, 32)),
    ("convs", lambda x: (lambda y: [y := F.conv2d(y, k) for k in kernels] and y)(x)),
]

# Interpretation 2: norm -> flatten -> perm2 -> reshape -> conv
ops2 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("flatten", lambda x: x.view(1, 3, 65536)),
    ("perm2", lambda x: torch.gather(x, 2, perm2.unsqueeze(0).long())),
    ("reshape", lambda x: x.view(1, 192, 32, 32)),
    ("convs", lambda x: (lambda y: [y := F.conv2d(y, k) for k in kernels] and y)(x)),
]

# Interpretation 3: norm -> patchify -> conv (no perm)
def patchify(x):
    # [1, 3, 256, 256] -> [1, 3, 8, 32, 8, 32] -> [1, 192, 32, 32]
    x = x.view(1, 3, 8, 32, 8, 32)
    x = x.permute(0, 1, 2, 4, 3, 5).contiguous()
    return x.view(1, 192, 32, 32)

ops3 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("patchify", patchify),
    ("convs", lambda x: (lambda y: [y := F.conv2d(y, k) for k in kernels] and y)(x)),
]

# Interpretation 4: norm -> flatten -> perm1 -> patchify reshape -> conv
def patchify_reshape(x):
    # [1, 3, 65536] -> interpret as patches
    x = x.view(1, 3, 8, 8, 32, 32)
    x = x.permute(0, 1, 2, 4, 3, 5).contiguous()
    return x.view(1, 192, 32, 32)

ops4 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("flatten", lambda x: x.view(1, 3, 65536)),
    ("perm1", lambda x: torch.gather(x, 2, perm1.unsqueeze(0).long())),
    ("patchify", patchify_reshape),
    ("convs", lambda x: (lambda y: [y := F.conv2d(y, k) for k in kernels] and y)(x)),
]

# Interpretation 5: No normalization
ops5 = [
    ("flatten", lambda x: x.view(1, 3, 65536)),
    ("perm1", lambda x: torch.gather(x, 2, perm1.unsqueeze(0).long())),
    ("reshape", lambda x: x.view(1, 192, 32, 32)),
    ("convs", lambda x: (lambda y: [y := F.conv2d(y, k) for k in kernels] and y)(x)),
]

# Interpretation 6: norm -> direct view -> conv (no perm)
ops6 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("direct_view", lambda x: x.contiguous().view(1, 192, 32, 32)),
    ("convs", lambda x: (lambda y: [y := F.conv2d(y, k) for k in kernels] and y)(x)),
]

# Interpretation 7: norm -> flatten -> no perm -> reshape -> conv
ops7 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("flatten", lambda x: x.view(1, 3, 65536)),
    ("reshape", lambda x: x.view(1, 192, 32, 32)),
    ("convs", lambda x: (lambda y: [y := F.conv2d(y, k) for k in kernels] and y)(x)),
]

# Run tests
try_forward("1: norm->flatten->perm1->reshape->conv", ops1)
try_forward("2: norm->flatten->perm2->reshape->conv", ops2)
try_forward("3: norm->patchify->conv", ops3)
try_forward("4: norm->flatten->perm1->patchify->conv", ops4)
try_forward("5: no_norm->flatten->perm1->reshape->conv", ops5)
try_forward("6: norm->direct_view->conv", ops6)
try_forward("7: norm->flatten->reshape(no_perm)->conv", ops7)

# Also try with reversed conv order
print("\n=== Testing reversed convolution order ===")
def convs_reversed(x):
    for k in reversed(kernels):
        x = F.conv2d(x, k)
    return x

ops8 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("patchify", patchify),
    ("convs_rev", convs_reversed),
]
try_forward("8: norm->patchify->convs_reversed", ops8)

# Check what the MSE would be without convolutions
print("\n=== Testing without convolutions ===")
ops9 = [
    ("normalize", lambda x: (x - mean.view(1, 3, 1, 1)) / std.view(1, 3, 1, 1)),
    ("patchify", patchify),
]

x = input_tensor.clone()
for op_name, op_fn in ops9:
    x = op_fn(x)

# Compare to inverted reference (before convs)
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze().float() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)
ref_before_conv = (inverse_matrix @ reference.view(192, 1024)).view(1, 192, 32, 32)

mse_pre = ((x - ref_before_conv) ** 2).mean().item()
print(f"9: norm->patchify (compare to ref before conv): MSE={mse_pre:.6f}")
