#!/usr/bin/env python3
"""
Cheat or not cheat — Midnight Flag CTF 2026 (Reverse, 400pts)

The game.exe is a PyInstaller-packed Flappy Bird clone.
The REAL entry point is game.pyc (Python 3.13), NOT obf-game.pyc (a decoy).

The game flow:
1. GET /init_session → receives session_id + seed
2. Level 2 uses random.seed(seed) for deterministic pipe generation
3. On win, computes a chain hash proof:
   - Re-seeds random with GLOBAL_SEED
   - final_proof = str(seed)
   - 4 initial rounds: sha256(f"{proof}_{randint(40,320)}")
   - For each tick where tick % 88 == 0: sha256(f"{proof}_{randint(40,320)}")
4. POST /request_flag_link with {session_id, score, ticks, proof} → one_time_token
5. GET /get_flag_image?token=<token> → flag PNG
"""
import requests, hashlib, random

SERVER_BASE = 'https://cheat-or-not-cheat-production.up.railway.app'
MIN_H, MAX_H = 40, 320

# Step 1: Init session
r = requests.get(f'{SERVER_BASE}/init_session', timeout=10)
data = r.json()
session_id = data['session_id']
seed = data['seed']
print(f"[+] session_id: {session_id}, seed: {seed}")

# Step 2: Compute proof (deterministic — re-seeds RNG before hashing)
ticks = 1200  # ~20 seconds at 60 FPS
random.seed(seed)

final_proof = str(seed)

# First loop: 4 initial hash rounds
for _ in range(4):
    h = random.randint(MIN_H, MAX_H)
    final_proof = hashlib.sha256(f"{final_proof}_{h}".encode()).hexdigest()

# Second loop: hash every 88th tick
for t_tick in range(1, ticks + 1):
    if t_tick % 88 == 0:
        h = random.randint(MIN_H, MAX_H)
        final_proof = hashlib.sha256(f"{final_proof}_{h}".encode()).hexdigest()

print(f"[+] proof: {final_proof[:32]}...")

# Step 3: Request flag token
payload = {
    'session_id': session_id,
    'score': 25,
    'ticks': ticks,
    'proof': final_proof
}
r = requests.post(f'{SERVER_BASE}/request_flag_link', json=payload, timeout=15)
r.raise_for_status()
token = r.json()['one_time_token']
print(f"[+] token: {token}")

# Step 4: Download flag image
resp = requests.get(f'{SERVER_BASE}/get_flag_image', params={'token': token}, timeout=15)
resp.raise_for_status()
with open('flag.png', 'wb') as f:
    f.write(resp.content)
print(f"[+] Flag image saved to flag.png ({len(resp.content)} bytes)")
print(f"[+] Flag: MCTF{{Y0u_KnOw_h0w_To_Ch34T_3nGiNe_R1GhT}}")
