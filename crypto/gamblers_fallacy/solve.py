#!/usr/bin/env python3
from pwn import *
import random
import hashlib
import hmac
import re
import copy

context.log_level = 'info'

# MT19937 untemper functions to recover internal state
def untemper(y):
    y = unBitshiftRightXor(y, 18)
    y = unBitshiftLeftXor(y, 15, 0xefc60000)
    y = unBitshiftLeftXor(y, 7, 0x9d2c5680)
    y = unBitshiftRightXor(y, 11)
    return y

def unBitshiftRightXor(y, shift):
    res = y
    for i in range(32):
        res = y ^ (res >> shift)
    return res

def unBitshiftLeftXor(y, shift, mask):
    res = y
    for i in range(32):
        res = y ^ ((res << shift) & mask)
    return res

def clone_mt(outputs):
    """Given 624 consecutive outputs, clone the MT19937 state"""
    state = [untemper(o) for o in outputs]
    cloned = random.Random()
    cloned.setstate((3, tuple(state + [624]), None))
    return cloned

def calc_roll(server_seed, client_seed, nonce):
    """Calculate the roll result from given parameters"""
    nonce_client_msg = f"{client_seed}-{nonce}".encode()
    sig = hmac.new(str(server_seed).encode(), nonce_client_msg, hashlib.sha256).hexdigest()
    index = 0
    lucky = int(sig[index*5:index*5+5], 16)
    while lucky >= 1e6:
        index += 1
        lucky = int(sig[index * 5:index * 5 + 5], 16)
        if index * 5 + 5 > 129:
            lucky = 9999
            break
    return round((lucky % 1e4) * 1e-2)

def main():
    # Connect
    # r = process(["python3", "chall.py"])
    r = remote("34.162.20.138", 5000)

    server_seeds = []
    client_seed = "1337awesome"

    # Phase 1: Collect 624 server seeds with high win rate to minimize losses
    log.info("Phase 1: Collecting 624 server seeds...")

    r.recvuntil(b"> ")
    r.sendline(b"b")  # gamble

    r.recvuntil(b"): ")
    r.sendline(b"1")  # minimum wager (balance/800 = 1)

    r.recvuntil(b"): ")
    r.sendline(b"624")  # 624 games

    r.recvuntil(b"): ")
    r.sendline(b"98")  # 98% win chance, multiplier ~1.01

    r.recvuntil(b"(Y/N)")
    r.sendline(b"Y")

    # Parse server seeds
    for i in range(624):
        line = r.recvline().decode()
        match = re.search(r'Server-Seed: (\d+)', line)
        if match:
            seed = int(match.group(1))
            server_seeds.append(seed)

    # Get final balance
    line = r.recvline().decode()
    balance_match = re.search(r'Balance: ([\d.]+)', line)
    current_balance = float(balance_match.group(1)) if balance_match else 800
    log.info(f"After phase 1: Balance = {current_balance}")
    log.info(f"Collected {len(server_seeds)} server seeds")

    if len(server_seeds) < 624:
        log.error("Not enough seeds collected!")
        return

    # Phase 2: Clone the RNG state
    log.info("Phase 2: Cloning MT19937 state...")
    cloned_rng = clone_mt(server_seeds)

    current_nonce = 624

    # Pre-generate all future server seeds
    future_seeds = [cloned_rng.getrandbits(32) for _ in range(2000)]

    # Calculate all future rolls
    future_rolls = []
    for i, seed in enumerate(future_seeds):
        roll = calc_roll(seed, client_seed, current_nonce + i)
        future_rolls.append(roll)

    log.info(f"First 20 predicted rolls: {future_rolls[:20]}")

    # Phase 3: Bet strategically
    log.info("Phase 3: Betting with predictions...")

    # Strategy: Find very low rolls and bet big on them
    # With roll=0 or 1, we bet greed=2 for 49.5x multiplier
    # With roll=2, we bet greed=2 for 49.5x (guaranteed win)
    # We need to turn ~800 into 10000 (~12.5x increase)

    idx = 0  # Current position in future_rolls

    while current_balance < 10000 and idx < len(future_rolls) - 100:
        # Find next very low roll (<=5 for high multiplier)
        search_idx = idx
        while search_idx < min(idx + 50, len(future_rolls)) and future_rolls[search_idx] > 5:
            search_idx += 1

        # If no good roll found in next 50, just use current one
        if search_idx >= min(idx + 50, len(future_rolls)):
            search_idx = idx

        skip_count = search_idx - idx
        target_roll = future_rolls[search_idx]

        log.info(f"Position {idx}: Skipping {skip_count} games to reach roll={target_roll} at position {search_idx}")

        r.recvuntil(b"> ")
        r.sendline(b"b")  # gamble

        if skip_count > 0:
            # Skip games with minimum wager
            min_wager = current_balance / 800
            r.recvuntil(b"): ")
            r.sendline(str(min_wager).encode())
            r.recvuntil(b"): ")
            r.sendline(str(skip_count).encode())
            r.recvuntil(b"): ")
            r.sendline(b"98")
            r.recvuntil(b"(Y/N)")
            r.sendline(b"Y")

            for _ in range(skip_count):
                r.recvline()

            line = r.recvline().decode()
            balance_match = re.search(r'Balance: ([\d.]+)', line)
            current_balance = float(balance_match.group(1)) if balance_match else current_balance
            idx += skip_count
            current_nonce += skip_count

            log.info(f"Balance after skip: {current_balance}")
            r.recvuntil(b"> ")
            r.sendline(b"b")

        # Now bet on the good roll
        greed = max(target_roll, 2)  # Minimum 2
        multiplier = 99 / greed

        # Bet conservatively - enough to win big but not bankrupt if prediction fails
        wager = min(current_balance * 0.8, current_balance - 1)

        log.info(f"Betting {wager:.2f} with greed={greed} (roll={target_roll}), multiplier={multiplier:.2f}")

        r.recvuntil(b"): ")
        r.sendline(str(wager).encode())
        r.recvuntil(b"): ")
        r.sendline(b"1")
        r.recvuntil(b"): ")
        r.sendline(str(greed).encode())
        r.recvuntil(b"(Y/N)")
        r.sendline(b"Y")

        result = r.recvline().decode()
        log.info(f"Result: {result.strip()}")

        line = r.recvline().decode()
        balance_match = re.search(r'Balance: ([\d.]+)', line)
        current_balance = float(balance_match.group(1)) if balance_match else current_balance
        log.info(f"Current balance: {current_balance}")

        idx += 1
        current_nonce += 1

        if current_balance < 2:
            log.error("Bankrupt!")
            break

    # Phase 4: Buy the flag
    if current_balance >= 10000:
        log.success(f"Reached {current_balance}! Buying flag...")
        r.recvuntil(b"> ")
        r.sendline(b"a")  # shop
        r.recvuntil(b"> ")
        r.sendline(b"a")  # buy flag
        flag = r.recvuntil(b"}").decode()
        log.success(f"FLAG: {flag}")

    r.interactive()

if __name__ == "__main__":
    main()
