# Forbidden Script Ritual

**Category:** Web | **Difficulty:** Medium | **Flag:** `MCTF{d28ba1ed8b0d74195002b2844e16d4df}`

## TL;DR
A Flask app injects a URL hostname into both the CSP header and inline JavaScript. IDNA encoding NFKC-normalizes fullwidth Unicode characters to their ASCII equivalents, bypassing the forbidden character filter, injecting `script-src 'unsafe-inline'` into CSP, and executing arbitrary JavaScript to steal the bot's cookie.

## What We're Given
- Flask web app with a `domain` query parameter controlling CSP and inline JS
- Puppeteer bot that visits the page with a FLAG cookie
- Forbidden characters: `" ' ; , \n \r < >`

## The Trick: IDNA Normalization
Python's `.encode('idna')` applies NFKC normalization:

| Unicode | Char | NFKC → ASCII | Purpose |
|---------|------|-------------|---------|
| U+FF1B | fullwidth ; | `;` | CSP directive separator |
| U+FF07 | fullwidth ' | `'` | CSP keyword quotes |
| U+FF02 | fullwidth " | `"` | JS string break |

These fullwidth characters pass the filter but after IDNA encoding become real ASCII characters.

## The Injection
After IDNA encoding, the hostname becomes:
```
x;script-src 'unsafe-inline' ;a=";console.log(document.cookie);b="
```

**In CSP:** First `script-src 'unsafe-inline'` wins over the later `script-src 'self'`.

**In JS:** The `"` breaks the string, `console.log(document.cookie)` executes, and `b=""` absorbs the trailing quote.

## Key Takeaways
- **IDNA normalization** bypasses character filters via fullwidth Unicode (U+FF00 block)
- Injecting into **both CSP and JS** simultaneously requires careful dual-context validity
- `urlparse` lowercases hostnames — injected code must be lowercase-compatible
