import subprocess
import string
import time

charset = string.ascii_letters + string.digits + string.punctuation

def test_password_time(password, trials=3):
    """Test a password and return average execution time"""
    times = []
    for _ in range(trials):
        start = time.perf_counter()
        proc = subprocess.run(
            ['node', 'runner.mjs'],
            input=password + '\n',
            capture_output=True,
            text=True,
            timeout=5
        )
        elapsed = time.perf_counter() - start
        times.append(elapsed)
    return sum(times) / len(times)

# Try to find the password length by timing
print("Timing different lengths...")
for length in [20, 25, 30, 35, 40]:
    avg_time = test_password_time("a" * length, trials=5)
    print(f"Length {length}: {avg_time:.4f}s")

# Now try to find the password character by character
print("\nBrute forcing first character...")
best_char = None
best_time = 0

# Test with assumed length of 30
base = "!" * 30  # baseline

for c in charset:
    test = c + "!" * 29
    avg_time = test_password_time(test, trials=2)
    if avg_time > best_time:
        best_time = avg_time
        best_char = c
    print(f"'{c}': {avg_time:.4f}s")
    
print(f"\nBest first character: '{best_char}' with time {best_time:.4f}s")
