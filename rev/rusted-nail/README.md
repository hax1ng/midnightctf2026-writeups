# Rusted Nail

**Category:** Reversing | **Difficulty:** Medium | **Flag:** `MCTF{648fb8f43abd22d821ad5130af3e9b8813ecf956}`

## TL;DR
A Rust binary with a custom RNG-based password validation. Reverse the validation logic, recover the RNG seed, and compute the correct password to get the flag.

## Key Takeaways
- Rust binaries require careful analysis of the standard library wrappers
- Custom RNG implementations can often be reversed if the seed space is small enough
- Binary Ninja's decompiler handles Rust reasonably well with type annotations
