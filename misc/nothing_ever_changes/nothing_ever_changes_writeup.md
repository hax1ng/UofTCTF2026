# Nothing Ever Changes - Writeup

**Category:** Misc
**Points:** 500
**Author:** SteakEnthusiast

## TL;DR

Create PNG image pairs where two files have the **exact same MD5 hash** but display **different images** that fool a machine learning model. Classic MD5 collision meets adversarial ML!

## The Challenge

We're given a server that accepts a zip file containing 10 pairs of PNG images. For each pair, the server checks some wild requirements:

1. `img1` must be **pixel-identical** to a reference image of a digit (0-9)
2. `img2` can differ by only a few pixels (a "budget" ranging from 10-65 pixels)
3. `img1` must classify as the original digit
4. `img2` must classify as a **different** target digit
5. **Both files must have the same MD5 hash**

Wait, what? Two different images with the same hash? And they need to fool an AI? This challenge is a beautiful mashup of two classic security concepts.

## Understanding the Problem

Let's break down what's being asked:

### Part 1: MD5 Collisions

MD5 is a cryptographic hash function that's been broken for years. It's possible to create two different files that produce the same MD5 hash - this is called a "collision."

For PNG files specifically, there's a clever technique using **UniColl** (a type of identical-prefix collision) that exploits how PNG parsers read chunks. The trick is:

- PNG files are made up of "chunks" with length, type, data, and CRC
- By carefully crafting collision blocks, you can make the length field differ between two files
- One file's parser sees a short chunk and reads Image A
- The other file's parser sees a long chunk that "eats" Image A, then reads Image B
- Same bytes after the collision = same MD5 hash!

### Part 2: Adversarial Examples

Neural networks can be fooled by tiny, carefully-crafted perturbations to images. A picture of a "0" can be tweaked by changing just a few pixels to make the model think it's a "1" - even though humans would still clearly see a "0".

This is called an **adversarial example**, and it's a real security concern for ML systems.

## The Solution

### Step 1: Get the Collision Tools

I grabbed the excellent [corkami/collisions](https://github.com/corkami/collisions) repository which has pre-computed MD5 collision blocks for PNG files:

```bash
git clone https://github.com/corkami/collisions.git /tmp/collisions
```

The magic files are `png1.bin` and `png2.bin` - two 192-byte blocks that have the same MD5 but contain different chunk lengths (113 vs 369 bytes for the `cOLL` chunk).

### Step 2: Generate Adversarial Images

For each reference digit, I needed to create a slightly modified version that fools the model. I used a PGD (Projected Gradient Descent) attack:

```python
# Simplified version of the attack
for iteration in range(max_iterations):
    # Get gradient of loss w.r.t. target class
    loss = CrossEntropyLoss(model(image), target_class)
    grad = compute_gradient(loss, image)

    # Update image in direction that increases target class confidence
    image = image - step_size * sign(grad)

    # Project back to budget constraint (max N pixels changed)
    image = project_to_budget(original, image, budget)
```

### Step 3: Build the Collision PNGs

The PNG collision structure looks like this:

```
[Collision Block] + [Suffix]

Where Suffix = [CRC][sKIP chunk][Image2 data][CRC][Image1 data]
```

For the **short** collision block:
- `cOLL` chunk ends early
- Parser sees `sKIP` chunk which skips over Image2
- Parser then reads Image1 (reference)

For the **long** collision block:
- `cOLL` chunk extends 256 bytes more
- This "eats" the `sKIP` header and Image2 becomes visible
- Parser reads Image2 (adversarial), stops at its IEND

Both files have identical bytes after the collision blocks, so same MD5!

### Step 4: Solve the Proof-of-Work

The server requires a kCTF-style PoW using the "sloth" function:

```python
def sloth_root(x, difficulty, modulus):
    exp = (modulus + 1) // 4
    for _ in range(difficulty):
        x = pow(x, exp, modulus) ^ 1
    return x
```

With difficulty 31337, this takes about 30 seconds with gmpy2.

### Step 5: Submit and Win!

```python
response = requests.post(
    "http://35.245.68.223:5000/submit",
    files={"file": ("submission.zip", zip_data)},
    headers={
        "X-PoW-Token": token,
        "X-PoW-Solution": solution
    }
)
```

## The Flag

```
uoftctf{d1d_y0u_kn0w_4_UofT_pr0f3550r_m4d3_th3_JSMA_p4p3r(https://doi.org/10.48550/arXiv.1511.07528)???}
```

The flag references the **JSMA (Jacobian-based Saliency Map Attack)** paper - a foundational work on adversarial examples co-authored by a UofT professor! How fitting.

## Key Takeaways

1. **MD5 is dead** - Don't use it for security. These collision techniques are well-documented and easy to use.

2. **ML models are fragile** - Tiny perturbations invisible to humans can completely fool neural networks.

3. **The combination is powerful** - Imagine malware that looks identical (same hash) to a trusted file but behaves differently when processed by an ML-based security scanner. Scary stuff!

## Files

- `solve.py` - Main solver script
- `pow_solver.py` - kCTF PoW solver
- `output/` - Generated collision pairs

## Resources

- [corkami/collisions](https://github.com/corkami/collisions) - Amazing MD5 collision toolkit
- [UniColl paper](https://github.com/corkami/collisions/blob/master/unicoll.md) - How the collision technique works
- [JSMA paper](https://arxiv.org/abs/1511.07528) - The adversarial examples paper referenced in the flag
- [kCTF PoW](https://github.com/google/kctf) - Google's CTF infrastructure including PoW

## Final Thoughts

This was a really creative challenge that combined two seemingly unrelated security concepts. The title "Nothing Ever Changes" is a clever hint - the hash never changes even though the images do!

The challenge description's pun about "hash out the details" was the key hint pointing toward MD5 collisions. Sometimes CTF authors are too clever for their own good... or just clever enough. :)

GG to SteakEnthusiast for a fun challenge!
