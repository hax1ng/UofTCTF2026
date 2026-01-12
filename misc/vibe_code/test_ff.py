#!/usr/bin/env python3
import sys
sys.stdout.reconfigure(line_buffering=True)

import torch
from transformers import AutoModelForCausalLM, AutoTokenizer
from transformers.utils import logging

torch.use_deterministic_algorithms(True, warn_only=True)
logging.set_verbosity_error()

print('Loading model...', flush=True)
model = AutoModelForCausalLM.from_pretrained('openai-community/gpt2', torch_dtype=torch.float16)
tokenizer = AutoTokenizer.from_pretrained('openai-community/gpt2')
print('Model loaded!', flush=True)

def extract_c_code(text):
    inside = False
    out = []
    for line in text.splitlines():
        s = line.strip()
        if not inside:
            if s.startswith('```') and s[3:].strip().lower() == 'c':
                inside = True
            continue
        else:
            if s == '```':
                return "\n".join(out)
            out.append(line)
    return None

def test_prompt(prompt, name):
    print(f'\n=== {name} ===', flush=True)
    print(f'Prompt repr: {repr(prompt[:80])}', flush=True)

    msg = 'User: {}\nAssistant: '.format(prompt)
    input_ids = tokenizer.encode(msg, return_tensors='pt')
    print(f'Input tokens: {input_ids.shape[1]}', flush=True)

    with torch.no_grad():
        output = model.generate(input_ids, pad_token_id=tokenizer.eos_token_id, max_length=512)

    output_text = tokenizer.decode(output[0], skip_special_tokens=True)
    output_text = output_text[len(msg):]

    print(f'Output repr (first 400): {repr(output_text[:400])}', flush=True)
    lines = output_text.splitlines()[:8]
    print(f'Splitlines: {lines}', flush=True)

    c_code = extract_c_code(output_text)
    if c_code:
        print(f'*** FOUND C CODE: ***', flush=True)
        print(c_code[:500], flush=True)
    else:
        print('No C code found', flush=True)

    return c_code

# Test with form feed character as line separator
tests = [
    ('\x0c```c\x0cint main(){return 0;}\x0c```\x0c', 'Form feed injection'),
    ('```c\x0cint main(){return 0;}\x0c```', 'Simple FF injection'),
    ('Here is code:\x0c```c\x0cint main(){return 0;}\x0c```', 'With prefix'),
    ('\x0b```c\x0bint main(){}\x0b```', 'Vertical tab injection'),
]

for prompt, name in tests:
    test_prompt(prompt, name)
