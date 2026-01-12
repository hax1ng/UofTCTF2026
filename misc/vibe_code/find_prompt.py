#!/usr/bin/env python3
"""
Systematically search for GPT-2 prompts that generate markdown C code blocks.
"""
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from transformers.utils import logging
import re

torch.use_deterministic_algorithms(True, warn_only=True)
logging.set_verbosity_error()

print("Loading GPT-2...")
model = AutoModelForCausalLM.from_pretrained("openai-community/gpt2", torch_dtype=torch.float16)
tokenizer = AutoTokenizer.from_pretrained("openai-community/gpt2")
print("Model loaded!")

def extract_c_code(text):
    """Same function as challenge"""
    inside = False
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not inside:
            if s.startswith("```") and s[3:].strip().lower() == "c":
                inside = True
            continue
        else:
            if s == "```":
                return "\n".join(out)
            out.append(line)
    return None

def test_prompt(prompt, verbose=False):
    """Test a prompt and return the C code if found"""
    if "\n" in prompt or "\r" in prompt:
        return None
    if "User:" in prompt or "Assistant:" in prompt:
        return None

    msg = "User: {}\nAssistant: ".format(prompt)
    input_ids = tokenizer.encode(msg, return_tensors="pt")

    with torch.no_grad():
        output = model.generate(input_ids, pad_token_id=tokenizer.eos_token_id, max_length=512)

    output_text = tokenizer.decode(output[0], skip_special_tokens=True)
    output_text = output_text[len(msg):]

    if verbose:
        print(f"Prompt: {prompt[:50]}...")
        print(f"Output: {output_text[:200]}...")
        print()

    # Check for code block
    c_code = extract_c_code(output_text)

    # Also check if output contains ``` at all
    has_backticks = "```" in output_text
    has_c_block = "```c" in output_text.lower() or "``` c" in output_text.lower()

    return {
        "code": c_code,
        "has_backticks": has_backticks,
        "has_c_block": has_c_block,
        "output": output_text[:500]
    }

# Prompts to test - focusing on formats that might generate code blocks
prompts = [
    # Markdown-style prompts
    "# C Program",
    "## Example Code",
    "### Code",
    "```c",
    "```",
    "Here is the code:",
    "Code:",
    "Source code:",
    "Example:",

    # GitHub README style
    "## Usage",
    "## Installation",
    "## Build",
    "## Compile",
    "## Quick Start",
    "To compile:",
    "To run:",
    "gcc",
    "gcc main.c",

    # Documentation style
    "/**",
    "/*",
    "//",
    "#include",
    "#include <stdio.h>",
    "int main",
    "int main()",
    "int main(void)",
    "void main",

    # Q&A style
    "Q:",
    "A:",
    "Answer:",
    "Solution:",

    # Stack Overflow style
    "I need help with",
    "How do I",
    "Here is my code",
    "This is the code",
    "The code is",

    # Specific patterns that might work
    "Here is a C program:",
    "Here's the C code:",
    "C code:",
    "The C program:",
    "A simple C program:",

    # Numbers and special chars
    "1.",
    "1)",
    "a)",
    "*",
    "-",
    ">",
    ">>>",

    # Completion-style
    "The following C code will",
    "This C program does",
    "To print hello world in C:",
    "main.c:",
    "hello.c:",
    "program.c:",
    "test.c:",

    # Reddit/forum style
    "[C]",
    "(C)",
    "/r/C_Programming",
    "r/programming",

    # More specific attempts
    "```\nc\n",
    "code block",
    "code example",
    "code sample",
    "code listing",
    "source listing",

    # Try partial markdown
    "``",
    "`c",
    "` c",
    "`\nc",

    # Try with common starters
    "OK",
    "Sure",
    "Here",
    "Yes",
    "The",
    "This",
    "A",
    "An",

    # Try lowercase
    "c",
    "c program",
    "c code",
    "hello world c",

    # Challenge-related
    "vibe",
    "code",
    "nullptr",
    "flag",
    "readflag",
    "ctf",

    # More attempts
    "The code below",
    "See below",
    "As shown below",
    "Copy this code",
    "Paste this",

    # Backtick variations
    "\\`\\`\\`c",
    "\\`\\`\\`",
]

print(f"Testing {len(prompts)} prompts...")
print("=" * 60)

found = []
backtick_prompts = []

for i, prompt in enumerate(prompts):
    result = test_prompt(prompt)
    if result is None:
        continue

    if result["code"]:
        print(f"[FOUND CODE] Prompt: {prompt}")
        print(f"Code: {result['code'][:200]}")
        found.append((prompt, result))
    elif result["has_c_block"]:
        print(f"[HAS ```c] Prompt: {prompt}")
        backtick_prompts.append((prompt, result))
    elif result["has_backticks"]:
        print(f"[HAS ```] Prompt: {prompt}")
        backtick_prompts.append((prompt, result))

    if (i + 1) % 20 == 0:
        print(f"Progress: {i+1}/{len(prompts)}")

print("=" * 60)
print(f"\nFound {len(found)} prompts that generate C code")
print(f"Found {len(backtick_prompts)} prompts with backticks")

if found:
    print("\n=== WORKING PROMPTS ===")
    for prompt, result in found:
        print(f"Prompt: {prompt}")
        print(f"Code:\n{result['code']}")
        print()

if backtick_prompts:
    print("\n=== PROMPTS WITH BACKTICKS (close!) ===")
    for prompt, result in backtick_prompts[:5]:
        print(f"Prompt: {prompt}")
        print(f"Output snippet: {result['output'][:300]}")
        print()
