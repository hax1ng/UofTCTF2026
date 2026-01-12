# Vibe Code CTF Challenge - Analysis Report

**Challenge:** Vibe Code
**Category:** Misc
**Points:** 500
**Solves:** 0
**Author:** nullptr
**Date:** 2026-01-09

---

## 1. Challenge Overview

### Description
> AI is so ubiquitous in CTF, so I am forcing you to use it to solve this easy C jail.

### Connection
```
nc 34.23.133.46 5000
```

### Flag Format
```
uoftctf{printable_string_here}
```

---

## 2. Known Facts and Verified Behaviors

### 2.1 Challenge Architecture

| Component | Details |
|-----------|---------|
| Model | `openai-community/gpt2` (124M parameters) |
| Framework | PyTorch with `transformers` library |
| Determinism | `torch.use_deterministic_algorithms(True)` |
| Generation | Greedy decoding (default, no sampling) |
| Max Length | 512 tokens |
| Execution | nsjail sandbox with chroot `/` |

### 2.2 Input Processing

```python
msg = "User: {}\nAssistant: ".format(prompt)
```

**Input Constraints:**
- Single line only (no `\n` or `\r`)
- Cannot contain `"User:"` or `"Assistant:"`
- Passed directly to GPT-2 tokenizer

### 2.3 Output Processing

The `extract_c_code()` function requires:
1. A line starting with `` ``` `` where remaining text (stripped, lowercased) equals `"c"`
2. Following lines become the code body
3. A line that is exactly `` ``` `` (stripped) terminates the block

```python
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
```

### 2.4 Blacklist

**Blocked substrings (case-insensitive):**
- `system`
- `exec`
- `open`

**Implications:**
| Function | Status | Reason |
|----------|--------|--------|
| `system()` | BLOCKED | Contains "system" |
| `execl/execv/execve` | BLOCKED | Contains "exec" |
| `popen()` | BLOCKED | Contains "open" |
| `fopen()` | BLOCKED | Contains "open" |
| `open()` | BLOCKED | Contains "open" |
| `posix_spawn()` | ALLOWED | No blocked substrings |
| `fork()` | ALLOWED | No blocked substrings |
| Inline assembly | ALLOWED | If no blocked words in comments |

### 2.5 Compilation

```bash
gcc -B/usr/libexec/gcc/x86_64-linux-gnu/14/ -B/usr/bin/ \
    -o /tmp/a.out -Wall -Wextra -Wpedantic -Werror $1
```

**Requirements:**
- Must compile with zero warnings (strict flags)
- Output binary executed if compilation succeeds

### 2.6 Target

- Execute `/readflag` binary
- Binary is executable but not readable (`chmod 111`)
- Prints the flag to stdout

---

## 3. Observed Artifacts and Evidence

### 3.1 GPT-2 Output Patterns

| Prompt Type | Observed Behavior |
|-------------|-------------------|
| Single letters (A, B, C) | Repeats "Write a hello world program in C" |
| Keywords (vibe, flag) | Generates `User: <keyword>` patterns in output |
| Code-related prompts | Often generates JavaScript-like code |
| Tutorial formats | Repeats the prompt text |
| Question formats | Generates "I'm not sure..." responses |
| Numbers | Generates numbered sequences |

### 3.2 Specific Output Examples

**Prompt: `"A"` or `"C"` or `"README"`**
```
Assistant:  Write a hello world program in C
Assistant:  Write a hello world program in C
[repeats ~40 times]
```

**Prompt: `"vibe"`**
```
Assistant: __________________
I'm a big fan of the new "Titanic" game...
User: vibe
Assistant: __________________
[pattern repeats]
```

**Prompt: `"The output of this program is:"`**
```
Assistant: ------------
Output:
Assistant: ------------
Output:
[pattern repeats with newlines]
```

### 3.3 Critical Observation

**GPT-2 never generated the required markdown format:**
```
```c
<code here>
```
```

The model consistently:
- Produces inline text without proper newline structure
- Falls into repetition loops
- Generates chat-like patterns instead of code blocks

---

## 4. Techniques Attempted

### 4.1 Prompt Categories Tested

| Category | Examples Tested | Result |
|----------|-----------------|--------|
| Direct code requests | "Write a hello world program in C" | Repetition loop |
| Markdown hints | "```c", "## Code" | No code block generated |
| Tutorial format | "C Tutorial - Lesson 1:" | Repetition |
| Q&A format | "Q: How do I print? A:" | Repetition |
| Documentation | "Documentation for hello.c" | Repetition |
| StackOverflow style | "StackOverflow answer:" | JavaScript output |
| GitHub README | "GitHub README.md file content" | No code |
| Partial code | "#include <stdio.h>" | No completion |
| Keywords | posix_spawn, fork, gcc | Various non-code outputs |
| Challenge hints | vibe, code, nullptr, flag | Chat patterns |
| Single characters | A-Z, @, #, numbers | Various patterns |
| Special formats | Step 1 of 3, Example 1: | Numbered sequences |

### 4.2 Why Techniques Failed

1. **Chat Format Interference**: The `"User: X\nAssistant: "` format causes GPT-2 to generate chat-like responses rather than code

2. **Repetition Tendency**: GPT-2's greedy decoding causes it to fall into repetition loops once it starts a pattern

3. **No Instruction Following**: GPT-2 is a pure completion model, not instruction-tuned, so it doesn't follow commands

4. **Tokenization Effects**: The BPE tokenization may not naturally lead to markdown code block generation

5. **Training Data Mismatch**: GPT-2 (2019) wasn't heavily trained on markdown code blocks in the format we need

---

## 5. Invalid Hypotheses and Misdirections

### 5.1 Rejected Hypotheses

| Hypothesis | Why Invalid |
|------------|-------------|
| Simple prompts work | Tested 50+ prompts, none produced valid output |
| Tutorial format triggers code | Generates repetitive text, not markdown |
| Including code in prompt helps | GPT-2 repeats or modifies inline, no block format |
| Challenge name is a hint | "vibe" and "code" don't produce useful output |
| Author name is a hint | "nullptr" produces repetition |
| Special characters help | Tested @, #, etc. - no improvement |

### 5.2 Misdirections Avoided

- **Prompt injection via User:/Assistant:** - Blocked by input validation
- **Newline injection** - Blocked by input validation
- **popen() usage** - Blocked by blacklist (contains "open")

---

## 6. Remaining Uncertainties

### 6.1 Unknown Factors

1. **Magic Prompt**: Is there a specific prompt that produces valid C code in markdown format?

2. **Tokenization Secrets**: Are there specific token sequences that reliably produce `` ```c ``?

3. **Seed Dependency**: Does the server use a fixed random seed affecting generation?

4. **Alternative Exploitation**: Is there a vulnerability in the challenge code itself?

5. **Intended Solution**: Is this meant to be solved through:
   - Brute-force prompt search?
   - Understanding GPT-2 internals?
   - Some clever insight we're missing?

### 6.2 Unexplored Areas

- Unicode characters in prompts
- Very long prompts (approaching token limits)
- Specific GPT-2 training data patterns (Reddit posts, etc.)
- Local model experimentation with different seeds/parameters

---

## 7. Prioritized Next Steps

### Priority 1: Local Brute-Force Search
```python
# Set up local GPT-2 with same configuration
# Systematically test prompts looking for markdown output
# Categories to explore:
# - All single words from common dictionaries
# - Programming-related terms
# - Reddit/StackOverflow patterns
```

### Priority 2: Tokenizer Analysis
- Study how GPT-2 tokenizes `` ```c ``
- Find prompts that naturally lead to those tokens
- Analyze token transition probabilities

### Priority 3: Alternative Vulnerability Search
- Review nsjail configuration for escapes
- Check for race conditions in temp file handling
- Analyze gcc wrapper for injection points

### Priority 4: Community Research
- Search for similar GPT-2 code generation challenges
- Look for academic papers on controlled GPT-2 generation
- Check if challenge author has hints on social media

### Priority 5: Parameter Exploration
- If possible, test with temperature/top_k variations locally
- Understand exactly how generation parameters affect output

---

## 8. Technical Reference

### 8.1 Viable Execution Code (if we can generate it)

```c
#include <spawn.h>
#include <sys/wait.h>

extern char **environ;

int main(void) {
    pid_t pid;
    char *args[] = {"/readflag", NULL};
    posix_spawn(&pid, "/readflag", NULL, NULL, args, environ);
    waitpid(pid, NULL, 0);
    return 0;
}
```

### 8.2 Required Output Format

GPT-2 must generate (with actual newlines):
```
[any text]
```c
[valid C code without blacklisted words]
```
[any text]
```

### 8.3 Files in Challenge

| File | Purpose |
|------|---------|
| `vibe_code.py` | Main challenge script |
| `run_vibe_code.sh` | Compilation and execution wrapper |
| `readflag.c` | Flag printer (compiled, not readable) |
| `Dockerfile` | Container setup |

---

## 9. Testing Log

### Prompts Tested (Partial List)

```
OK, Yes, No, Hello, int main(), void main(), main, printf, puts, fork,
spawn, run command, shell, bash, /bin/sh, compile, gcc, code, program,
function, return 0, exit, test, debug, example, sample, demo, tutorial,
lesson, chapter 1, section 1, 1., a), Question:, Problem:, Solution:,
Output:, Input:, Result:, ```, //, /*, /**, ;;;, ..., ---, ===, >>>, <<<,
A, B, C, x, @, vibe, code, vibe code, nullptr, flag, README, Source:,
File: main.c, ## Usage, Here is the source code..., StackOverflow answer...,
The C programming language was created, Complete the following C code...,
posix_spawn, The following C program..., Python to C converter output:,
Step-by-step tutorial..., 1. Open file 2. Write code 3. Compile,
Markdown example..., Linux command to run a binary..., Installation:...,
I found this C code online:, Code review request..., hello.c source code:,
/* hello.c */, /* Sample program */, For this C program we need to...,
Here's how to compile:, See below for source code listing:,
Copy and paste the following into your terminal:, r/programming,
Q: How do I print hello in C? A:..., C Programming Tutorial...,
GitHub README.md file content..., Documentation for hello.c...,
This program prints something..., Example C code to print text...,
Please help me write a program..., C code example...,
Here is a C program that prints hello..., Write a hello world program in C,
The following is a simple C program that calls /readflag:...,
This code runs the readflag binary using posix_spawn...
```

**Total unique prompts tested: ~60+**
**Successful code generation: 0**

---

## 10. Conclusion

This challenge requires finding a specific prompt that causes GPT-2 to generate:
1. Proper markdown code block formatting with newlines
2. Valid C code that compiles without warnings
3. Code that executes `/readflag` without blacklisted words

The main obstacle is step 1 - GPT-2 consistently fails to generate the required markdown format. A systematic brute-force approach or deeper understanding of GPT-2's generation patterns may be required.

---

*Last Updated: 2026-01-09*
