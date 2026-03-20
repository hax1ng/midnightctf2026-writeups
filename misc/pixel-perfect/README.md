# Pixel Perfect

**Category:** Misc | **Difficulty:** Easy | **Flag:** `MCTF{C_1s_V3ry_P0w3rful_4nd_4LL_H15_53Cr3ts_4r3_S4f3_H3r3_1n_th3_M1ghTy_C0d3}`

## TL;DR
A C jail escape where you provide one line of C code with a strict character blacklist. The trick is using `gets()` + `system()` with tab characters instead of spaces and a struct for buffer space.

## What We're Given
A Python jail (`jail.py`) that:
1. Reads one line of C code from the user
2. Checks it against a banned character list
3. Wraps it in `int main() { <your code> }` and compiles with `gcc -w -O3`
4. Runs the compiled binary

The flag is at `/flag-<random64chars>.txt` on the server.

## The Banned Characters
```
#[]<>#%$:_ '"*=,?\\/|0123456789-+
```

This eliminates: `#include`, string literals, assignment, numeric literals, `__builtin_*`, pointer dereference, array subscripts, arithmetic, and **spaces**.

What's left: `a-zA-Z(){}; .!~&^@` and **tab characters** (which are valid C whitespace).

## The Trick
Three key insights:

1. **Tab as whitespace**: Space is banned, but tab (`\t`) is not. In C, tabs are valid whitespace separators (`char\ta` compiles the same as `char a`).

2. **Implicit function declarations**: With `-w` suppressing warnings, `gets()` and `system()` can be called without `#include`.

3. **`gets()` + `system()` combo**: Declare a struct buffer using tab-separated `char` members, call `gets(&s)` to read a command, then `system(&s)` to execute it.

## The Payload
```c
struct{char\ta;char\tb;...char\tz;}s;gets(&s);system(&s);
```

This declares a 26-byte struct `s`, reads a command into it via `gets()`, then executes it with `system()`. After compilation, we send `cat /flag*` as stdin.

## Key Takeaways
- **Tab vs space**: When space is blacklisted, `\t`, `\v`, and `\f` are also valid C whitespace
- **`gets()` is your friend in jails**: It reads arbitrary input without needing string literals
- **Structs as arrays**: When `[]` is banned, a struct with multiple `char` members gives you a contiguous buffer
