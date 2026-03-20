# Coke

**Category:** Crypto | **Difficulty:** Hard | **Flag:** `MCTF{h4rdc0re_rank_metr1c_extens10n_overb4ck}`

## TL;DR
A rank metric code-based cryptosystem using Gabidulin codes with a distortion matrix. We recover the distortion space, project it out, decode the resulting Gabidulin code, and decrypt the AES-encrypted flag.

## The Challenge
We're given a public key matrix `Gpub` over GF(2^64), a ciphertext vector `y`, and AES-encrypted flag data. The cryptosystem is based on rank metric codes — specifically a distorted Gabidulin code.

## Solution
The attack proceeds in four phases:

1. **Distortion Recovery** — Stack Frobenius powers of `Gpub` and compute the kernel to identify the distortion subspace
2. **Projection** — Project out the distortion to recover the underlying Gabidulin code structure
3. **Support Recovery** — Use Frobenius relations to recover the evaluation points of the Gabidulin code
4. **Decoding** — Apply SageMath's built-in Gabidulin decoder (Gao algorithm) to recover the message, then use it to derive the AES key and decrypt the flag

The implementation uses SageMath for finite field arithmetic and Gabidulin code decoding.

## Key Takeaways
- Rank metric cryptography is an active area of post-quantum research
- The distortion technique adds security but can be reversed through Frobenius power analysis
- SageMath's `sage.coding.gabidulin_code` module handles the heavy lifting once the code structure is recovered
