# Flashy

**Category:** Web3 | **Difficulty:** Hard (496 pts) | **Flag:** `MCTF{compilo_goes_brrrrrrrrrrrrrrrrr}`

## TL;DR
A flash loan contract uses `transient` storage for its reentrancy guard, but `delete _locked` compiles to `SSTORE` instead of `TSTORE` — zeroing out the `owner` variable in regular storage. This lets us bypass access control and drain all tokens.

## What We're Given
- A Solidity 0.8.28 flash loan contract with a custom `ReentrancyGuard`
- A wrapped ETH token with deposit/withdraw 1:1
- 99 ETH as the player; the pool has 100,100 tokens and 1 ETH

## The Bug
The `_remove()` function uses `delete _locked` which compiles to `SSTORE(0, 0)` instead of `TSTORE(0, 0)`. This zeros regular storage slot 0 — which is the `owner` variable.

```
PUSH0       ; slot = 0
TLOAD       ; check _locked (transient) ✓
...
PUSH1 0x01
PUSH0
TSTORE      ; _locked = 1 (correct) ✓
PUSH0
DUP1
SSTORE      ; sstore(0, 0) — BUG! Zeros owner!
```

The `onlyOwner` modifier doesn't revert — it sets `isOwner = true` when `msg.sender == owner`. Since `owner == address(0)`, `buyowner` skips the 100k token requirement.

## Exploit (4 Transactions)

1. **Zero owner** — Call fallback function, `_remove()` zeroes `owner`
2. **Set feeRecipient** — `buyowner()` with `owner == 0` sets our contract as fee recipient
3. **Drain** — Force-send ETH, call `buyowner()`, receive ETH callback, `withdraw()` all tokens during callback
4. **Transfer** — Send tokens to player wallet

## Key Takeaways
- **Transient storage (EIP-1153) is new** — `delete` may not behave as expected for transient variables
- **Storage layout matters** — `owner` at slot 0 was critical to understanding the bug
- **`onlyOwner` that doesn't revert** is a classic CTF pattern
- The flag name (`compilo_goes_brrrrrrrrrrrrrrrrr`) confirms it's an intentional compiler bug
