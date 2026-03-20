# Midnight Flag CTF 2026 Writeups

Writeups and solve scripts from **Midnight Flag CTF 2026**.

## Scoreboard

| # | Challenge | Category | Difficulty | Flag |
|---|-----------|----------|------------|------|
| 1 | [Beneath the Fourth Moon](crypto/beneath-the-fourth-moon/) | Crypto | Medium | `MCTF{eb9b65...}` |
| 2 | [Coke](crypto/coke/) | Crypto | Hard | `MCTF{h4rdc0re_rank_metr1c_extens10n_overb4ck}` |
| 3 | [Duke's DBar](forensics/dukes-dbar/) | Forensics | Hard | `MCTF{CVE-2024-9264:...}` |
| 4 | [Until Time](forensics/until-time/) | Forensics | Hard | `MCTF{0c36d68f...}` |
| 5 | [DevilDiagram](misc/devil-diagram/) | Misc | Medium | `MCTF{SUPERMIDNIGHTFLAG}` |
| 6 | [Pixel Perfect](misc/pixel-perfect/) | Misc | Easy | `MCTF{C_1s_V3ry_P0w3rful_...}` |
| 7 | [Where Was Chine](osint/where-was-chine/) | OSINT | Medium | `MCTF{Zhaoyuan_Park}` |
| 8 | [Canvas of Fear](pwn/canvas-of-fear/) | Pwn | Hard | `MCTF{Wh3n_Fe4r_3sc4p3_Th3_C4NV4S}` |
| 9 | [heapn0te-ic](pwn/heapnote/) | Pwn | Hard | `MCTF{Th1s_0ne_w4s_1nt3resintg_...}` |
| 10 | [Revenant](pwn/revenant/) | Pwn | Medium | `MCTF{Wh4t_w4s_th4t_1d3a_...}` |
| 11 | [Cheat or Not Cheat](rev/cheat-or-not-cheat/) | Reversing | Hard | `MCTF{Y0u_KnOw_h0w_To_Ch34T_...}` |
| 12 | [Rusted Nail](rev/rusted-nail/) | Reversing | Medium | `MCTF{648fb8f43abd22d...}` |
| 13 | [Clash of Flans](web/clash-of-flans/) | Web | Medium | `MCTF{7hr33-ch4rs_pr0bl3m}` |
| 14 | [Forbidden Script Ritual](web/forbidden-script-ritual/) | Web | Medium | `MCTF{d28ba1ed8b0d74195002b...}` |
| 15 | [Flashy](web3/flashy/) | Web3 | Hard | `MCTF{compilo_goes_brrrrrrrrrrrrrrrrr}` |

**15 challenges solved** across 8 categories.

## Categories

### Crypto
- **[Beneath the Fourth Moon](crypto/beneath-the-fourth-moon/)** -- Euler's sum of powers conjecture; the famous Elkies (1988) counterexample to a quartic Diophantine equation.
- **[Coke](crypto/coke/)** -- Rank metric code-based cryptography; Gabidulin code decoding with distortion recovery using SageMath.

### Forensics
- **[Duke's DBar](forensics/dukes-dbar/)** -- CVE-2024-9264 exploitation in Grafana 11.0.0 with `sqlExpressions` enabled; DuckDB `read_blob()` for arbitrary file exfiltration.
- **[Until Time](forensics/until-time/)** -- Timeroasting attack reconstruction from a PCAP; MS-SNTP MAC cracking to recover a machine account password.

### Misc
- **[DevilDiagram](misc/devil-diagram/)** -- XY plotter audio demodulation; extracting instantaneous frequency from stereo channels via Hilbert transform to reconstruct a drawn image.
- **[Pixel Perfect](misc/pixel-perfect/)** -- C jail escape with a strict character blacklist; using tab whitespace, `gets()`+`system()`, and struct buffers.

### OSINT
- **[Where Was Chine](osint/where-was-chine/)** -- Cross-platform username enumeration leading from Twitter to GitHub, with hidden GPS coordinates pointing to Zhaoyuan Park in Handan, China.

### Pwn
- **[Canvas of Fear](pwn/canvas-of-fear/)** -- XSS -> signed integer overflow in heap pixel indexing -> OOB read/write -> House of Apple 2 FSOP via a Puppeteer bot.
- **[heapn0te-ic](pwn/heapnote/)** -- Heap note with XOR cipher overflow; GF(2)^64 decomposition for tcache poisoning; House of Apple 2 + `setcontext` stack pivot for SUID root shell.
- **[Revenant](pwn/revenant/)** -- Buffer overflow bypassing a custom userland shadow stack via recursive call frame targeting.

### Reversing
- **[Cheat or Not Cheat](rev/cheat-or-not-cheat/)** -- PyInstaller-packed Flappy Bird with decoy entry point; deterministic chain hash proof replication.
- **[Rusted Nail](rev/rusted-nail/)** -- Rust binary reverse engineering with custom RNG cracking.

### Web
- **[Clash of Flans](web/clash-of-flans/)** -- PHP deserialization via cookie array bypass; magic method gadget chain with path traversal + 100-char truncation.
- **[Forbidden Script Ritual](web/forbidden-script-ritual/)** -- IDNA/NFKC normalization bypass injecting into both CSP headers and inline JavaScript simultaneously.

### Web3
- **[Flashy](web3/flashy/)** -- Solidity transient storage compiler bug; `delete` on a `transient` variable compiles to `SSTORE`, zeroing the `owner` slot.

## Repository Structure

```
.
├── README.md
├── crypto/
│   ├── beneath-the-fourth-moon/
│   └── coke/
├── forensics/
│   ├── dukes-dbar/
│   └── until-time/
├── misc/
│   ├── devil-diagram/
│   └── pixel-perfect/
├── osint/
│   └── where-was-chine/
├── pwn/
│   ├── canvas-of-fear/
│   ├── heapnote/
│   └── revenant/
├── rev/
│   ├── cheat-or-not-cheat/
│   └── rusted-nail/
├── web/
│   ├── clash-of-flans/
│   └── forbidden-script-ritual/
└── web3/
    └── flashy/
```

Each challenge directory contains:
- `README.md` -- Full writeup
- `solve.py` (or equivalent) -- Exploit/solve script
