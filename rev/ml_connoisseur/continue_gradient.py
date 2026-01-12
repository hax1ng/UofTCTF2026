#!/usr/bin/env python3
"""
Continue gradient descent from last checkpoint.
"""

import torch
import numpy as np
import sys
sys.path.insert(0, '/home/kali/Downloads/UofTCTF2026/rev/ml_connoisseur')
import model as model_obf
from PIL import Image
import time

print("Loading model...", flush=True)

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

ref_bufs = [
    weights['G0gosqu1d.GOg0SQu1D'],
    weights['G0gosqu1d.G0G0SQu1D'],
    weights['G0gosqu1d.GOG0squ1D_61074']
]
reference = torch.cat(ref_bufs, dim=0).view(1, 192, 32, 32)

feature_output = [None]
def hook_fn(module, input, output):
    feature_output[0] = output

model.G0gosqu1d.register_forward_hook(hook_fn)

# Load previous result
print("Loading previous result...", flush=True)
img = Image.open('gradient_result.png').convert('RGB')
arr = np.array(img, dtype=np.float32) / 255.0
x = torch.from_numpy(arr).permute(2, 0, 1).contiguous().unsqueeze(0).requires_grad_(True)

optimizer = torch.optim.Adam([x], lr=0.05)  # Lower learning rate for fine-tuning

print("Continuing optimization...", flush=True)
best_mse = float('inf')
best_x = None

for i in range(40):  # 40 more iterations
    start_time = time.time()

    optimizer.zero_grad()
    _ = model(x)
    features = feature_output[0]
    loss = ((features - reference) ** 2).mean()
    loss.backward()
    optimizer.step()

    with torch.no_grad():
        x.clamp_(0, 1)

    mse = loss.item()
    elapsed = time.time() - start_time

    if mse < best_mse:
        best_mse = mse
        best_x = x.clone().detach()
        # Save checkpoint
        result = best_x.squeeze(0).clamp(0, 1)
        img_np = (result.permute(1, 2, 0).numpy() * 255).astype(np.uint8)
        Image.fromarray(img_np).save('gradient_result.png')

    print(f"Iter {i+1}: MSE={mse:.6f}, time={elapsed:.1f}s", flush=True)

    if mse < 0.001:
        print("*** SUCCESS! ***", flush=True)
        break

print(f"\nBest MSE: {best_mse:.6f}", flush=True)

# Final test
import subprocess
result = subprocess.run(['python3', 'chal.py', 'gradient_result.png'],
                      capture_output=True, text=True, timeout=120)
print(f"chal.py output: {result.stdout.strip()}", flush=True)
