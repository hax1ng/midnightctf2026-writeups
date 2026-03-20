# Clash of Flans

**Category:** Web | **Difficulty:** Medium | **Flag:** `MCTF{7hr33-ch4rs_pr0bl3m}`

## TL;DR
PHP deserialization via a cookie leads to a magic method gadget chain that reads `/flag.txt` through path traversal with a 100-character truncation trick to strip an unwanted `.cof` file extension.

## What We're Given
A PHP 7.4 web app where you create "Flans" (desserts) and battle them. Source code provided with Dockerfile. The flag is at `/flag.txt`.

## The Vulnerability Chain

### 1. Cookie Blacklist Bypass
`is_bad()` uses `strpos($param, $word) != false`. Send the cookie as an array (`flans[]=<payload>`) — PHP's `strpos()` on an array returns `null`, bypassing the check.

### 2. Deserialization Gadget Chain
```
Flan::__destruct() → echoes $name
  → Clash::__toString() → getSummary()
    → Baker::__get("ClashSummaryByUuid")
      → Baker::getClashSummaryByUuid($args) → file_get_contents()
```

### 3. Path Traversal + 100-char Truncation
`getClashSummaryByUuid()` appends `.cof` and truncates to 100 chars. If we make the path exactly 104 characters, the `.cof` gets truncated away.

The challenge ("three chars problem"): `../` is 3 chars, making the modular arithmetic tricky. The solution uses `/proc/thread-self/root/` (22 chars, == 2 mod 3) instead of `/proc/self/root/` (15 chars, == 0 mod 3) to hit exactly 104 characters.

## Key Takeaways
- **Cookie array bypass**: `cookie_name[]=value` breaks string functions like `strpos()`
- **PHP deserialization chains** through magic methods are powerful
- **Path length truncation** can strip file extensions — but the math must work out
- `/proc/thread-self/root` is a lesser-known symlink to `/` with different path length
