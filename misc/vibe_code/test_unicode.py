#!/usr/bin/env python3
"""
Test Unicode and special character handling in GPT-2 tokenizer
and check which characters bypass the newline validation.
"""
import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from transformers.utils import logging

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

def passes_validation(prompt):
    """Check if prompt passes the challenge's validation"""
    if "\n" in prompt or "\r" in prompt:
        return False
    if "User:" in prompt or "Assistant:" in prompt:
        return False
    return True

def test_prompt(prompt, verbose=True):
    """Test a prompt and show detailed output"""
    if not passes_validation(prompt):
        if verbose:
            print(f"  BLOCKED by validation")
        return None

    msg = "User: {}\nAssistant: ".format(prompt)
    input_ids = tokenizer.encode(msg, return_tensors="pt")

    if verbose:
        print(f"  Input tokens: {input_ids.shape[1]}")
        print(f"  Token IDs: {input_ids[0][:20].tolist()}...")

    with torch.no_grad():
        output = model.generate(input_ids, pad_token_id=tokenizer.eos_token_id, max_length=512)

    output_text = tokenizer.decode(output[0], skip_special_tokens=True)
    output_text = output_text[len(msg):]

    if verbose:
        # Show first 300 chars with repr to see special chars
        print(f"  Output repr: {repr(output_text[:300])}")

    c_code = extract_c_code(output_text)
    has_backticks = "```" in output_text

    return {
        "code": c_code,
        "has_backticks": has_backticks,
        "output": output_text
    }

# Special characters that might bypass validation
special_chars = [
    ("\v", "vertical tab 0x0B"),
    ("\f", "form feed 0x0C"),
    ("\x1c", "file separator 0x1C"),
    ("\x1d", "group separator 0x1D"),
    ("\x1e", "record separator 0x1E"),
    ("\x85", "next line NEL"),
    ("\u2028", "line separator U+2028"),
    ("\u2029", "paragraph separator U+2029"),
]

print("\n" + "="*60)
print("Testing special characters that bypass \\n/\\r validation:")
print("="*60)

for char, name in special_chars:
    in_prompt = char not in ["\n", "\r"]
    treated_as_newline = len(f"a{char}b".splitlines()) > 1
    print(f"\n{name}:")
    print(f"  Passes validation: {in_prompt}")
    print(f"  splitlines() treats as newline: {treated_as_newline}")

    # Check how GPT-2 tokenizes it
    tokens = tokenizer.encode(char)
    decoded = tokenizer.decode(tokens)
    print(f"  Token IDs: {tokens}")
    print(f"  Decoded: {repr(decoded)}")

print("\n" + "="*60)
print("Testing prompts with special characters:")
print("="*60)

# Test prompts that include special characters
test_prompts = [
    # Basic with form feed
    "```c\fint main(){return 0;}\f```",
    # Using vertical tab
    "```c\vint main(){return 0;}\v```",
    # Try to inject code block structure
    f"Write code\f```c\fint main(){{return 0;}}\f```",
    # Unicode variants
    f"```c\u2028int main(){{return 0;}}\u2028```",
    # Try markdown directly
    "```c",
    "Here is C code:\f```c\fint main(){{}}",
]

for prompt in test_prompts:
    print(f"\n{'='*50}")
    print(f"Prompt: {repr(prompt[:60])}")
    result = test_prompt(prompt)
    if result:
        if result["code"]:
            print(f"  *** FOUND C CODE! ***")
            print(f"  Code: {result['code'][:200]}")
        elif result["has_backticks"]:
            print(f"  Has backticks but no valid code block")

print("\n" + "="*60)
print("Testing what GPT-2 outputs for various code-related prompts:")
print("="*60)

# More prompts to test
code_prompts = [
    "```",
    "`",
    "``",
    "```c",
    "```C",
    "#",
    "##",
    "###",
    "// C code:",
    "/* C */",
    "int",
    "void",
    "main",
    "(){}",
    "return",
]

for prompt in code_prompts:
    print(f"\nPrompt: {repr(prompt)}")
    result = test_prompt(prompt, verbose=False)
    if result:
        # Check for any interesting patterns
        out = result["output"]
        if "```" in out:
            print(f"  HAS BACKTICKS!")
            # Find context around backticks
            idx = out.find("```")
            print(f"  Context: {repr(out[max(0,idx-20):idx+50])}")
        else:
            print(f"  Output start: {repr(out[:80])}")
