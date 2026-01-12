# ML Connoisseur Writeup

**Category:** Reverse Engineering
**Points:** 338
**Solves:** 8
**Author:** SteakEnthusiast

## TL;DR

We reversed an obfuscated PyTorch neural network, discovered it had a hidden "backdoor" that triggers when input features match a secret reference, and used gradient descent to reconstruct the original image - which had the flag written on it!

**Flag:** `uoftctf{m0d3l_1nv3R510N}`

---

## The Challenge

We're given:
- `chal.py` - Entry point script
- `model.py` - A heavily obfuscated neural network (~1900 lines)
- `weights.pt` - Model weights (104MB)
- `examples/` - Sample digit images (0-9)

Running `python chal.py examples/0.png` outputs a digit (0-9). The goal? Find an image that makes the model output something special.

## Initial Analysis

### The Obfuscation

Opening `model.py` is... painful. Everything is obfuscated:

```python
def G0goSQuId_531543(gOgosqU1D, g0G0SqU1d):
    return gOgosqU1D ^ g0G0SqU1d
```

All the function names are variations of "GoGoSquid" (a reference to a Chinese TV show - cute easter egg!). After some analysis, I discovered **all the obfuscation functions are just XOR operations** with key 42.

Decoding the strings revealed what the code actually does:
- `eval`, `print`, `torch.load`, etc.

### Understanding the Model

After deobfuscating, the model structure became clear:

1. **Feature Extractor** (`G0gosqu1d`): Takes a 256x256 RGB image, runs it through a complex VM with 631 instructions, outputs features of shape `[1, 192, 32, 32]`

2. **Classifier** (`G0Gosquid`): A standard CNN that classifies digits 0-9

3. **The Backdoor**: If the extracted features match a stored "reference" with MSE < 0.001, return 10 instead of a digit!

```python
# Pseudocode of what the model does
if MSE(features, reference) < 0.001:
    return 10  # "you got it!"
else:
    return classifier(features)  # Returns 0-9
```

And in `chal.py`:
```python
if output > 9:
    print("you got it!")
```

So we need to find an image whose features match this mysterious reference!

## The Virtual Machine

The feature extractor isn't a normal neural network - it's a **VM with 631 instructions** and 11 opcodes:

| Opcode | Count | Operation |
|--------|-------|-----------|
| 0 | 1 | Normalize input |
| 1 | 1 | Permute pixels |
| 2 | 1 | Reshape |
| 3 | 32 | Chunk/split |
| 4 | 192 | Add |
| 5 | 128 | ReLU |
| 6 | 64 | Conv2d |
| 7 | 32 | Concat |
| 8 | 32 | Swap |
| 9 | 82 | Scale |
| 10 | 66 | Other ops |

It's basically a ResNet-like architecture with 32 residual blocks, but implemented as a bytecode interpreter. Wild!

## First Attempt: Linear Inverse

I tried to compute the mathematical inverse:

1. Invert the convolution chain (32 conv kernels, each 192x192x1x1)
2. Invert the pixel permutation
3. Invert the normalization

```python
# Compute inverse of conv chain
forward_matrix = torch.eye(192)
for k in kernels:
    forward_matrix = k.squeeze() @ forward_matrix
inverse_matrix = torch.linalg.inv(forward_matrix)

# Apply inverse to reference
pre_conv = inverse_matrix @ reference.view(192, 1024)
```

This gave MSE = 0 in theory... but when I ran it through the actual model, MSE was 2.4! The problem? My "simulated forward pass" didn't account for all the ReLUs and residual connections in the VM.

## The Solution: Gradient Descent

Since the model is differentiable (it's PyTorch after all), I could use **gradient descent** to find an input that minimizes the MSE with the reference features.

The catch? Each forward pass took ~60 seconds due to the complex VM. But hey, we've got time!

```python
# Hook to capture features
def hook_fn(module, input, output):
    feature_output[0] = output

model.G0gosqu1d.register_forward_hook(hook_fn)

# Gradient descent
x = initial_guess.requires_grad_(True)
optimizer = torch.optim.Adam([x], lr=0.1)

for i in range(50):
    optimizer.zero_grad()
    _ = model(x)
    loss = ((feature_output[0] - reference) ** 2).mean()
    loss.backward()
    optimizer.step()
    x.data.clamp_(0, 1)  # Keep pixels valid
```

Starting from my linear inverse guess (MSE ~2.0), the optimization steadily improved:

```
Iter 1:  MSE = 1.982001
Iter 10: MSE = 0.184467
Iter 20: MSE = 0.006188
Iter 30: MSE = 0.002237
Iter 38: MSE = 0.000978  # Below threshold!
```

But wait - saving to PNG and reloading added quantization error, pushing MSE back above 0.001. A few more iterations accounting for the PNG round-trip got us to:

```
MSE_PNG = 0.000924 < 0.001
*** SUCCESS! ***
```

```bash
$ python chal.py best_result.png
you got it!
```

## The Flag

When I finally looked at the reconstructed image... there it was! A cute pink squid plushie (matching the "Go Go Squid" theme!) with the flag written on it:

![Solution Image](best_result.png)

**`uoftctf{m0d3l_1nv3R510N}`**

The flag "model inversion" perfectly describes the technique we used! The challenge author:
1. Created an image with the flag visible
2. Ran it through the model to get reference features
3. We had to invert the model to recover the original image

## Key Takeaways

1. **All the obfuscation was XOR** - Don't assume complex-looking code is actually complex
2. **Neural networks are invertible** (sort of) - With gradient descent, you can find inputs that produce desired outputs
3. **The flag was in plain sight** - Sometimes you just need to look at what you generated!

## Files

- `best_result.png` - The winning image
- `slow_gradient.py` - Initial gradient descent script
- `final_push.py` - Fine-tuning with PNG quantization awareness

## Tools Used

- Python 3
- PyTorch
- PIL/Pillow
- Lots of patience (each iteration = 60 seconds!)

---

*Total solve time: Several hours of reverse engineering + ~45 minutes of gradient descent*
