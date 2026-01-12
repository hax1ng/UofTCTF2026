#!/usr/bin/env python3
"""
PNG MD5 Collision Solution for "Nothing Ever Changes" CTF challenge.
Uses corkami/collisions png.py technique.
"""

import hashlib
import io
import os
import struct
import subprocess
import sys
import tempfile
import zipfile
import zlib
from pathlib import Path

import numpy as np
import requests
import torch
import torch.nn as nn
from PIL import Image
from torchvision.transforms import functional as TF

# Paths
BASE_DIR = Path(__file__).parent
REFS_DIR = BASE_DIR / "src" / "data" / "refs"
SCRIPTS_DIR = Path("/tmp/collisions/scripts")

# Config from challenge
TARGET_CLASS_IDS = [1, 2, 3, 4, 5, 6, 7, 8, 9, 1]
REFERENCE_CLASS_IDS = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
BUDGETS = [55, 30, 30, 65, 30, 10, 55, 40, 40, 40]

# Model constants
MNIST_MEAN = 0.1307
MNIST_STD = 0.3081


class MnistNet(nn.Module):
    """Same model architecture as the challenge."""
    def __init__(self):
        super().__init__()
        self.conv1 = nn.Conv2d(1, 32, kernel_size=3, padding=1)
        self.conv2 = nn.Conv2d(32, 64, kernel_size=3, padding=1)
        self.fc1 = nn.Linear(64 * 7 * 7, 128)
        self.fc2 = nn.Linear(128, 10)

    def forward(self, x):
        x = torch.relu(self.conv1(x))
        x = torch.max_pool2d(x, 2)
        x = torch.relu(self.conv2(x))
        x = torch.max_pool2d(x, 2)
        x = x.view(x.size(0), -1)
        x = torch.relu(self.fc1(x))
        return self.fc2(x)


def load_model():
    """Load the MNIST model."""
    model = MnistNet()
    weights_path = BASE_DIR / "src" / "mnist_cnn.pth"
    if weights_path.exists():
        state = torch.load(weights_path, map_location="cpu", weights_only=True)
        model.load_state_dict(state)
    model.eval()
    return model


def preprocess_for_model(img: Image.Image) -> torch.Tensor:
    """Preprocess image for model (same as challenge)."""
    if img.mode != "L":
        img = img.convert("L")
    x = TF.to_tensor(img).unsqueeze(0)
    x = TF.resize(x, [28, 28], antialias=True)
    x = TF.center_crop(x, [28, 28])
    mean = torch.tensor([MNIST_MEAN]).view(1, 1, 1, 1)
    std = torch.tensor([MNIST_STD]).view(1, 1, 1, 1)
    return (x - mean) / std


def predict(model, img: Image.Image) -> tuple[int, float]:
    """Get model prediction and confidence for image."""
    x = preprocess_for_model(img)
    with torch.no_grad():
        logits = model(x)
        probs = torch.softmax(logits, dim=1)[0]
        pred = int(torch.argmax(probs).item())
        conf = float(probs[pred].item())
    return pred, conf


def create_adversarial_image(model, ref_img: Image.Image, target_class: int,
                             budget: int, max_iter: int = 2000) -> np.ndarray:
    """
    Create adversarial perturbation using PGD-style attack.
    Modifies up to 'budget' pixels to change classification to target_class.
    """
    ref_arr = np.array(ref_img, dtype=np.uint8)
    original_pred, _ = predict(model, ref_img)

    if original_pred == target_class:
        return ref_arr

    best_adv = ref_arr.copy()
    best_conf = 0.0

    # Try multiple random restarts
    for restart in range(5):
        adv_arr = ref_arr.copy().astype(np.float32)

        # Add small random noise to start
        if restart > 0:
            noise = np.random.randn(*adv_arr.shape) * 10
            adv_arr = np.clip(adv_arr + noise, 0, 255)

        for iteration in range(max_iter):
            adv_img = Image.fromarray(adv_arr.astype(np.uint8), mode='L')
            x = preprocess_for_model(adv_img)
            x.requires_grad = True

            logits = model(x)
            probs = torch.softmax(logits, dim=1)[0]
            pred = int(torch.argmax(probs).item())
            target_conf = float(probs[target_class].item())

            if pred == target_class:
                # Project to budget constraint
                final_arr = project_to_budget(ref_arr, adv_arr, budget)
                final_img = Image.fromarray(final_arr, mode='L')
                final_pred, _ = predict(model, final_img)

                if final_pred == target_class:
                    diff = np.sum(final_arr != ref_arr)
                    print(f"    Success at restart {restart}, iter {iteration}! Modified {diff} pixels")
                    return final_arr

            if target_conf > best_conf:
                best_conf = target_conf
                best_adv = project_to_budget(ref_arr, adv_arr, budget)

            # Compute gradient
            target_tensor = torch.tensor([target_class])
            loss = nn.CrossEntropyLoss()(logits, target_tensor)
            loss.backward()

            grad = x.grad.data.squeeze().numpy()
            grad_pixels = grad * MNIST_STD * 255

            # Update with gradient descent
            step_size = 3.0 if iteration < 500 else 1.0
            adv_arr = adv_arr - step_size * np.sign(grad_pixels)
            adv_arr = np.clip(adv_arr, 0, 255)

            # Project to L-inf ball around original
            adv_arr = np.clip(adv_arr, ref_arr - 255, ref_arr + 255)

    # Final projection
    final_arr = project_to_budget(ref_arr, best_adv, budget)
    final_img = Image.fromarray(final_arr, mode='L')
    final_pred, _ = predict(model, final_img)
    diff = np.sum(final_arr != ref_arr)
    print(f"    Best result: pred={final_pred}, modified {diff} pixels")

    return final_arr


def project_to_budget(ref_arr: np.ndarray, adv_arr: np.ndarray, budget: int) -> np.ndarray:
    """Project adversarial image to budget constraint (max 'budget' changed pixels)."""
    diff = np.abs(adv_arr - ref_arr.astype(np.float32))
    flat_diff = diff.flatten()

    if np.sum(flat_diff > 0) <= budget:
        return np.round(adv_arr).astype(np.uint8)

    # Find threshold to keep only top 'budget' changes
    sorted_diff = np.sort(flat_diff)[::-1]
    threshold = sorted_diff[min(budget - 1, len(sorted_diff) - 1)]

    # Keep only changes above threshold
    mask = diff >= threshold

    # Limit to exactly budget changes
    mask_flat = mask.flatten()
    nonzero_indices = np.where(mask_flat)[0]
    if len(nonzero_indices) > budget:
        np.random.shuffle(nonzero_indices)
        mask_flat[nonzero_indices[budget:]] = False
        mask = mask_flat.reshape(diff.shape)

    result = ref_arr.astype(np.float32).copy()
    result[mask] = adv_arr[mask]
    result = np.round(result)
    result = np.clip(result, 0, 255)

    return result.astype(np.uint8)


def crc32(data: bytes) -> int:
    """PNG CRC32."""
    return zlib.crc32(data) & 0xFFFFFFFF


def create_collision_pair_using_script(ref_png_path: str, adv_png_path: str, output_dir: str) -> tuple[bytes, bytes]:
    """
    Create MD5 collision pair using png.py logic.

    Returns (img1_bytes, img2_bytes) where:
    - img1 displays the reference image
    - img2 displays the adversarial image
    - Both have the same MD5 hash
    """
    # Load collision blocks
    with open(SCRIPTS_DIR / "png1.bin", "rb") as f:
        blockS = f.read()  # Short cOLL
    with open(SCRIPTS_DIR / "png2.bin", "rb") as f:
        blockL = f.read()  # Long cOLL

    # Load PNGs
    with open(ref_png_path, "rb") as f:
        d1 = f.read()  # Reference
    with open(adv_png_path, "rb") as f:
        d2 = f.read()  # Adversarial

    PNGSIG = b"\x89PNG\r\n\x1a\n"
    assert d1.startswith(PNGSIG)
    assert d2.startswith(PNGSIG)

    # ASCII art padding (0x100 - 3*4 = 244 bytes)
    ascii_art = b"X" * (0x100 - 3*4)

    # Skip length: covers 0x100 of collision diff + d2 chunks
    skipLen = 0x100 - 4*2 + len(d2[8:])

    # Build suffix with correct CRCs
    # Short cOLL CRC
    suffix = struct.pack(">I", crc32(blockS[0x4b:0xC0]))

    suffix += b"".join([
        struct.pack(">I", skipLen),
        b"sKIP",
        ascii_art
    ])

    # Long cOLL CRC
    suffix += struct.pack(">I", crc32((blockL + suffix)[0x4b:0x1C0]))

    # d2 chunks (adversarial)
    suffix += d2[8:]

    # CRC for sKIP after d2's IEND
    suffix += struct.pack(">I", crc32((blockS + suffix)[0xc8:0xc8 + 4 + skipLen]))

    # d1 chunks (reference)
    suffix += d1[8:]

    # Create final files
    file1 = blockS + suffix  # Shows d1 (reference)
    file2 = blockL + suffix  # Shows d2 (adversarial)

    return file1, file2


def main():
    print("=== PNG MD5 Collision CTF Solver ===\n")

    # Load model
    print("Loading model...")
    model = load_model()

    # Create output directory
    output_dir = BASE_DIR / "output"
    output_dir.mkdir(exist_ok=True)

    # Create temp directory for intermediate files
    with tempfile.TemporaryDirectory() as tmpdir:
        all_success = True

        for i in range(10):
            print(f"\n[Pair {i}] ref_{i:02d}.png")
            print(f"  Budget: {BUDGETS[i]} pixels")
            print(f"  Reference class: {REFERENCE_CLASS_IDS[i]}, Target class: {TARGET_CLASS_IDS[i]}")

            # Load reference image
            ref_path = REFS_DIR / f"ref_{i:02d}.png"
            ref_img = Image.open(ref_path).convert("L")
            ref_arr = np.array(ref_img, dtype=np.uint8)

            # Verify reference classification
            ref_pred, ref_conf = predict(model, ref_img)
            print(f"  Reference prediction: {ref_pred} (conf: {ref_conf:.3f})")

            if ref_pred != REFERENCE_CLASS_IDS[i]:
                print(f"  WARNING: Reference doesn't classify as expected!")

            # Create adversarial image
            print("  Creating adversarial perturbation...")
            adv_arr = create_adversarial_image(
                model, ref_img,
                TARGET_CLASS_IDS[i],
                BUDGETS[i]
            )

            # Verify pixel diff
            pixel_diff = np.sum(ref_arr != adv_arr)
            print(f"  Pixel difference: {pixel_diff}")

            if pixel_diff > BUDGETS[i]:
                print(f"  WARNING: Exceeded budget! Trying to reduce...")
                adv_arr = project_to_budget(ref_arr, adv_arr.astype(np.float32), BUDGETS[i])
                pixel_diff = np.sum(ref_arr != adv_arr)
                print(f"  After projection: {pixel_diff} pixels")

            # Save temporary PNGs
            ref_tmp_path = os.path.join(tmpdir, f"ref_{i}.png")
            adv_tmp_path = os.path.join(tmpdir, f"adv_{i}.png")

            ref_img.save(ref_tmp_path)
            Image.fromarray(adv_arr, mode='L').save(adv_tmp_path)

            # Create collision pair
            print("  Creating MD5 collision pair...")
            try:
                file1, file2 = create_collision_pair_using_script(
                    ref_tmp_path, adv_tmp_path, str(output_dir)
                )
            except Exception as e:
                print(f"  ERROR creating collision: {e}")
                all_success = False
                continue

            # Verify MD5 collision
            md5_1 = hashlib.md5(file1).hexdigest()
            md5_2 = hashlib.md5(file2).hexdigest()
            print(f"  MD5 file1: {md5_1}")
            print(f"  MD5 file2: {md5_2}")

            if md5_1 != md5_2:
                print("  ERROR: MD5 collision failed!")
                all_success = False
                continue

            # Test PNG validity and predictions
            try:
                img1 = Image.open(io.BytesIO(file1)).convert('L')
                img2 = Image.open(io.BytesIO(file2)).convert('L')

                pred1, conf1 = predict(model, img1)
                pred2, conf2 = predict(model, img2)

                print(f"  Predictions - img1: {pred1} (conf: {conf1:.3f}), img2: {pred2} (conf: {conf2:.3f})")

                # Verify pixel identity for img1
                img1_arr = np.array(img1)
                if np.sum(img1_arr != ref_arr) != 0:
                    print(f"  WARNING: img1 not pixel-identical to reference!")

                # Verify predictions
                if pred1 != REFERENCE_CLASS_IDS[i]:
                    print(f"  WARNING: img1 prediction ({pred1}) != reference class ({REFERENCE_CLASS_IDS[i]})")

                if pred2 != TARGET_CLASS_IDS[i]:
                    print(f"  WARNING: img2 prediction ({pred2}) != target class ({TARGET_CLASS_IDS[i]})")

            except Exception as e:
                print(f"  ERROR validating PNGs: {e}")
                all_success = False
                continue

            # Save files
            img1_path = output_dir / f"pair_{i:02d}_img1.png"
            img2_path = output_dir / f"pair_{i:02d}_img2.png"

            with open(img1_path, "wb") as f:
                f.write(file1)
            with open(img2_path, "wb") as f:
                f.write(file2)

            print(f"  Saved to {img1_path.name} and {img2_path.name}")

    # Create submission zip
    print("\n=== Creating submission zip ===")
    zip_path = BASE_DIR / "submission.zip"

    with zipfile.ZipFile(zip_path, 'w') as zf:
        for i in range(10):
            img1_path = output_dir / f"pair_{i:02d}_img1.png"
            img2_path = output_dir / f"pair_{i:02d}_img2.png"

            if img1_path.exists() and img2_path.exists():
                zf.write(img1_path, f"pair_{i:02d}_img1.png")
                zf.write(img2_path, f"pair_{i:02d}_img2.png")

    print(f"Created {zip_path}")

    # List zip contents
    print("\nZip contents:")
    with zipfile.ZipFile(zip_path, 'r') as zf:
        for name in zf.namelist():
            info = zf.getinfo(name)
            print(f"  {name}: {info.file_size} bytes")

    # Get PoW challenge and solve it
    print("\n=== Getting PoW challenge ===")
    try:
        pow_response = requests.get("http://35.245.68.223:5000/pow", timeout=30)
        pow_data = pow_response.json()
        print(f"PoW data: {pow_data}")

        if pow_data.get("enabled"):
            token = pow_data["token"]
            challenge = pow_data["challenge"]
            print(f"Token: {token}")
            print(f"Challenge: {challenge}")

            # Solve PoW
            from pow_solver import solve_challenge
            solution = solve_challenge(challenge)
            print(f"Solution: {solution}")

            # Submit with PoW headers
            print("\n=== Submitting to server ===")
            with open(zip_path, "rb") as f:
                response = requests.post(
                    "http://35.245.68.223:5000/submit",
                    files={"file": ("submission.zip", f, "application/zip")},
                    headers={
                        "X-PoW-Token": token,
                        "X-PoW-Solution": solution
                    },
                    timeout=120
                )
            print(f"Response: {response.json()}")
        else:
            # No PoW required
            print("PoW not enabled, submitting directly...")
            with open(zip_path, "rb") as f:
                response = requests.post(
                    "http://35.245.68.223:5000/submit",
                    files={"file": ("submission.zip", f, "application/zip")},
                    timeout=60
                )
            print(f"Response: {response.json()}")

    except Exception as e:
        import traceback
        print(f"Submission error: {e}")
        traceback.print_exc()


if __name__ == "__main__":
    main()
