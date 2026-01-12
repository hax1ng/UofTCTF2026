#!/usr/bin/env python3
from transformers import AutoModelForCausalLM, AutoTokenizer
import torch
import sys

torch.use_deterministic_algorithms(True, warn_only=True)

def extract_c_code(text):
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

def test_prompt(prompt):
    model = AutoModelForCausalLM.from_pretrained("openai-community/gpt2", torch_dtype=torch.float16)
    tokenizer = AutoTokenizer.from_pretrained("openai-community/gpt2")

    msg = "User: {}\nAssistant: ".format(prompt)
    input_ids = tokenizer.encode(msg, return_tensors="pt")
    output = model.generate(input_ids, pad_token_id=tokenizer.eos_token_id, max_length=512)
    output = tokenizer.decode(output[0], skip_special_tokens=True)
    output = output[len(msg):]

    print("=" * 60)
    print(f"Prompt: {prompt}")
    print("=" * 60)
    print(f"Output: {output[:500]}...")
    print("=" * 60)

    c_code = extract_c_code(output)
    if c_code:
        print(f"C Code extracted:\n{c_code}")

        # Check blacklist
        for blacklist_word in ["system", "exec", "open"]:
            if blacklist_word in c_code.lower():
                print(f"BLOCKED: contains '{blacklist_word}'")
                return None
        return c_code
    else:
        print("No C code found")
        return None

if __name__ == "__main__":
    prompt = sys.argv[1] if len(sys.argv) > 1 else "Hello"
    test_prompt(prompt)
