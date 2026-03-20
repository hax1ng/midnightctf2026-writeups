# Cheat or Not Cheat

**Category:** Reversing | **Difficulty:** Hard | **Flag:** `MCTF{Y0u_KnOw_h0w_To_Ch34T_3nGiNe_R1GhT}`

## TL;DR
A PyInstaller-packed Flappy Bird game with a server-validated flag. The key trick: the real game logic is in `game.pyc` (Python 3.13), not the decoy `obf-game.pyc` (Python 3.11). The real code has a session-based proof-of-play system with a chain hash that must be replicated to get the flag from the server.

## What We're Given
A single `game.exe` — a Windows PE64 PyInstaller-packed binary. "Reach a score of 6666."

## The Decoy vs The Real Code

**Decoy:** `obf-game.pyc` (Python 3.11 magic `a70d0d0a`) — simpler Flappy Bird that sends `requests.post(url, timeout=6)` with no body. Dead end.

**Real:** `game.pyc` (Python 3.13 magic `f30d0d0a`) — has session management, deterministic RNG, and chain hash proof validation.

## The Proof Algorithm
When level 2 is won (score >= 25), the game computes `final_proof`:

```python
random.seed(GLOBAL_SEED)
final_proof = str(GLOBAL_SEED)

# 4 initial hash rounds
for _ in range(4):
    h = random.randint(40, 320)
    final_proof = sha256(f"{final_proof}_{h}").hexdigest()

# Hash every 88th game tick
for t_tick in range(1, ticks + 1):
    if t_tick % 88 == 0:
        h = random.randint(40, 320)
        final_proof = sha256(f"{final_proof}_{h}").hexdigest()
```

Since the RNG is re-seeded before proof computation, the proof is fully deterministic given the seed and ticks value. We replicate it without playing the game.

## Key Takeaways
- **Don't trust the first entry point** — PyInstaller can bundle multiple pyc files
- **Check the Python version** — magic bytes reveal the real entry point
- **Deterministic proofs can be replicated** — re-seeding means the chain hash is reproducible
- **Fake flags are distractions** — the binary contained ~6 fake `MCTF{...}` strings
