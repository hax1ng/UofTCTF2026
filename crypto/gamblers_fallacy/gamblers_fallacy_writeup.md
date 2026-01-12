# Gambler's Fallacy Writeup

**Category:** Crypto
**Author:** yoshixi
**Flag:** `uoftctf{ez_m3rs3nne_untwisting!!}`

## The Challenge

We're given a gambling game where we start with $800 and need to reach $10,000 to buy the flag. The description mentions it's "inspired by primedice" - a real crypto gambling site that's had some interesting vulnerabilities in the past.

Let's look at what we're working with.

## Understanding the Game

The game is pretty straightforward:
- You bet money on dice rolls
- You pick a "greed" value between 2-98
- If the roll is less than or equal to your greed, you win
- Lower greed = higher payout (because it's harder to win)

The payout multiplier is `99/greed`. So if you pick greed=2 (only win on rolls 0, 1, or 2), you get a 49.5x multiplier. Pick greed=98 (win on almost anything), you only get about 1.01x.

## The Vulnerability

Here's where it gets interesting. Let's look at how the dice roll is generated:

```python
def roll_dice(self) -> int:
    self.server_seed = random.getrandbits(32)
    nonce_client_msg = f"{self.client_seed}-{self.nonce}".encode()
    sig = hmac.new(str(self.server_seed).encode(), nonce_client_msg, hashlib.sha256).hexdigest()
    # ... math to turn sig into a roll between 0-99
```

And crucially, after each roll:

```python
print(f"Game {i:05}: Roll: {roll:02}, Reward: {reward_value}, Nonce: {self.nonce}, Client-Seed: {self.client_seed}, Server-Seed: {self.server_seed}")
```

**They show us the server seed after every single roll!**

Now, Python's `random` module uses something called the Mersenne Twister algorithm. It's a pseudorandom number generator (PRNG) - meaning it's not truly random, it just looks random. The key thing about Mersenne Twister is:

> If you can observe 624 consecutive 32-bit outputs, you can completely reconstruct its internal state and predict ALL future outputs.

Each `random.getrandbits(32)` call gives us one of those 32-bit outputs. So if we play 624 games, we get 624 server seeds, and then we know exactly what every future roll will be.

## The Attack Plan

1. **Farm server seeds** - Play 624 games with minimum bets and high greed (98%) so we win most of them and don't go broke
2. **Clone the RNG** - Use the collected seeds to rebuild the Mersenne Twister state
3. **Predict the future** - Calculate what all future rolls will be
4. **Get rich** - Find a predicted low roll (like 2 or 3), bet big with greed matching that roll, guaranteed win with huge multiplier
5. **Buy flag** - Cash in our winnings

## The Exploit

### Step 1: Collecting Seeds

First, we connect and play 624 games:

```python
r.sendline(b"b")      # gamble
r.sendline(b"1")      # minimum wager ($1)
r.sendline(b"624")    # play 624 games
r.sendline(b"98")     # 98% win chance
r.sendline(b"Y")      # confirm

# Parse out all the server seeds from the output
for i in range(624):
    line = r.recvline().decode()
    seed = int(re.search(r'Server-Seed: (\d+)', line).group(1))
    server_seeds.append(seed)
```

After this, we still have roughly $800 (we win most games at 98% odds).

### Step 2: Cloning the RNG

This is the cool crypto part. Mersenne Twister "tempers" its internal state before outputting numbers. We need to reverse that:

```python
def untemper(y):
    # Reverse the tempering transformation
    y = unBitshiftRightXor(y, 18)
    y = unBitshiftLeftXor(y, 15, 0xefc60000)
    y = unBitshiftLeftXor(y, 7, 0x9d2c5680)
    y = unBitshiftRightXor(y, 11)
    return y

def clone_mt(outputs):
    state = [untemper(o) for o in outputs]
    cloned = random.Random()
    cloned.setstate((3, tuple(state + [624]), None))
    return cloned
```

Now `cloned` will produce the exact same sequence as the server's RNG going forward.

### Step 3: Predicting Rolls

We can now calculate what every future roll will be:

```python
future_seeds = [cloned_rng.getrandbits(32) for _ in range(2000)]

future_rolls = []
for i, seed in enumerate(future_seeds):
    roll = calc_roll(seed, client_seed, current_nonce + i)
    future_rolls.append(roll)

print(f"Next 20 rolls: {future_rolls[:20]}")
# Output: [96, 30, 17, 7, 76, 67, 84, 95, 69, 22, 43, 79, 99, 63, 19, 44, 16, 51, 89, 62]
```

### Step 4: Winning Big

Looking at our predictions, we find roll=5 at position 46. Perfect!

- Skip 46 games with minimum bets
- Bet 80% of our balance (~$640) with greed=5
- Roll comes up 5 (as predicted), we win!
- Multiplier: 99/5 = 19.8x
- Payout: $640 × 19.8 = $12,684

```
[*] Betting 640.62 with greed=5 (roll=5), multiplier=19.80
[*] Result: Game 00000: Roll: 05, Reward: 12684.27...
[*] Current balance: 12844.42
```

### Step 5: Flag Time

With over $12,000 in the bank, we head to the shop and buy the flag:

```
[+] FLAG: uoftctf{ez_m3rs3nne_untwisting!!}
```

## Key Takeaways

1. **Never use `random` for security** - Python's random module is designed for simulations and games, not cryptographic applications. Use `secrets` module instead.

2. **Don't reveal RNG outputs** - Even if you think the actual random value is "protected" by hashing, leaking the seed defeats the whole purpose.

3. **Mersenne Twister is predictable** - It's a well-studied PRNG. Once you have 624 outputs (19,968 bits), you own it completely.

4. **The house doesn't always win** - Especially when you can see the future.

## Full Exploit

The complete solve script is in `solve.py`. Run it with:

```bash
python3 solve.py
```

## References

- [Mersenne Twister on Wikipedia](https://en.wikipedia.org/wiki/Mersenne_Twister)
- [Cracking Random Number Generators](https://jazzy.id.au/2010/09/22/cracking_random_number_generators_part_3.html)
- [Python random module docs](https://docs.python.org/3/library/random.html) (note the security warning!)
