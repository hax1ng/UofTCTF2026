import subprocess
import string
import time
import sys
from statistics import median

CHARSET = string.ascii_letters + string.digits + "_-!@#$%^&*()"

def test_password(pw):
    """Test if password is correct"""
    proc = subprocess.run(['node', 'runner.mjs'], input=pw + '\n', 
                         capture_output=True, text=True, timeout=5)
    return ": CORRECT" in proc.stdout

def time_password(pw, trials=5):
    """Time password validation with multiple trials"""
    times = []
    for _ in range(trials):
        start = time.perf_counter_ns()
        subprocess.run(['node', 'runner.mjs'], input=pw + '\n',
                      capture_output=True, text=True, timeout=5)
        times.append(time.perf_counter_ns() - start)
    return median(times)

# Reduced charset for faster testing
FAST_CHARSET = string.ascii_lowercase + string.digits + "_"

print("Attempting to brute force password...")
print("Testing length 30...")

# Try simple patterns first
password_found = None

# Test known chars that appeared in analysis
# From earlier: '4', 'B', '&', '@', '-', '%', '+', '#', '.'
known_chars = "4B&@-%+#."

# Try brute force with timing oracle
known = ""
for pos in range(30):
    print(f"\nPosition {pos}:", flush=True)
    timings = []
    
    for c in FAST_CHARSET:
        test_pw = known + c + "a" * (29 - pos)
        t = time_password(test_pw, trials=3)
        timings.append((c, t))
        print(f"  {c}: {t/1e6:.2f}ms", end="", flush=True)
        if (FAST_CHARSET.index(c) + 1) % 6 == 0:
            print()
    
    # Sort by timing (higher = potentially correct)
    timings.sort(key=lambda x: -x[1])
    print(f"\n  Top 3: {timings[:3]}")
    
    # Take the one with highest timing
    best_char = timings[0][0]
    known += best_char
    print(f"  Current: '{known}'")
    
    # Quick check if we got it
    full_test = known + "a" * (29 - pos)
    if test_password(full_test):
        print(f"\nPASSWORD FOUND: '{known}'")
        password_found = known
        break
    
    # Stop after first 5 positions for initial test
    if pos >= 4:
        print("\nStopping after 5 positions for review...")
        break

if password_found:
    print(f"\nFlag: uoftctf{{{password_found}}}")
