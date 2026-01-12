import subprocess
import string
import time
import sys

charset = string.ascii_letters + string.digits + "_-!@#$%^&*()[]{}|;:,.<>?/\\`~+= "

def test_password_detailed(password, trials=5):
    """Test a password and return timing info"""
    times = []
    for _ in range(trials):
        start = time.perf_counter_ns()
        proc = subprocess.run(
            ['node', 'runner.mjs'],
            input=password + '\n',
            capture_output=True,
            text=True,
            timeout=5
        )
        elapsed = time.perf_counter_ns() - start
        times.append(elapsed)
    return min(times), sorted(times)[len(times)//2], max(times)

def test_password(password):
    """Test a password and return if correct"""
    proc = subprocess.run(
        ['node', 'runner.mjs'],
        input=password + '\n',
        capture_output=True,
        text=True,
        timeout=5
    )
    return ": CORRECT" in proc.stdout

# Try bruteforce with 30 char password
print("=== Brute forcing password (30 chars) ===")

# First, establish baseline timing
base_password = "a" * 30
base_min, base_med, base_max = test_password_detailed(base_password)
print(f"Baseline timing: {base_med/1e6:.2f}ms")

# Try to find first character by timing
known = ""
position = 0

while position < 30:
    print(f"\nPosition {position}:")
    best_char = None
    best_time = 0
    
    for c in charset:
        test = known + c + "a" * (29 - position)
        min_t, med_t, max_t = test_password_detailed(test, trials=3)
        
        if med_t > best_time:
            best_time = med_t
            best_char = c
        
        # Print progress
        print(f"  '{c}': {med_t/1e6:.2f}ms", end="")
        if (charset.index(c) + 1) % 10 == 0:
            print()
    
    print(f"\n  Best: '{best_char}' with {best_time/1e6:.2f}ms")
    
    # Check if we found a clear winner
    known += best_char
    print(f"  Current guess: '{known}'")
    
    # Test if current prefix is correct
    if test_password(known + "a" * (29 - position)):
        print("  FOUND CORRECT PASSWORD!")
        break
    
    position += 1
    
    # Only do first few characters for now
    if position >= 3:
        break

print(f"\nFinal attempt: '{known}'")
