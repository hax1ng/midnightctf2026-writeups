# Duke's DBar

**Category:** Forensics | **Difficulty:** Hard | **Flag:** `MCTF{CVE-2024-9264:/var/lib/grafana/ctf/secret.csv:85.215.144.254:editor2}`

## TL;DR
A Grafana 11.0.0 instance with the `sqlExpressions` feature enabled was exploited via CVE-2024-9264, which allows arbitrary file reads through DuckDB's `read_blob()` function. The attacker used the `editor2` account from IP `85.215.144.254` to exfiltrate `/var/lib/grafana/ctf/secret.csv`.

## What We're Given
Two artifacts from a Grafana monitoring instance that was briefly exposed to the internet:
- `grafana.db` — the SQLite database backing Grafana
- `grafana.log` — the application log

The challenge description mentions a "recent vulnerability" was used to exfiltrate a local file, and we need to find: the CVE, the file path, the attacker's IP, and the username.

## Initial Recon
The log starts with Grafana 11.0.0 booting up and immediately reveals a critical configuration:

```
GF_FEATURE_TOGGLES_ENABLE=sqlExpressions
```

This is a huge red flag. The `sqlExpressions` feature toggle enables SQL-based expressions in Grafana, which internally uses DuckDB. This is the exact condition needed for **CVE-2024-9264**.

The database has 5 users: `admin`, `viewer1`, `editor1`, `sa-1-checkup` (service account), and `editor2`.

## The Vulnerability
**CVE-2024-9264** is a critical vulnerability in Grafana's SQL Expressions feature. When `sqlExpressions` is enabled, Grafana uses DuckDB to evaluate SQL expression queries. DuckDB includes functions like `read_blob()`, `read_text()`, and `read_csv()` that can read arbitrary files from the filesystem.

Any Grafana user with at least Viewer permissions can exploit this:

```sql
SELECT content FROM read_blob('/etc/passwd')
```

## Finding the Evidence

Searching the logs for `read_blob`:

```
t=2025-12-02T10:20:16Z "SELECT content FROM read_blob('/etc/passwd')"
t=2025-12-02T10:20:37Z "SELECT content FROM read_blob('/var/lib/grafana/ctf/secret.csv')"
```

Two queries, ~21 seconds apart. Classic attack pattern — first read `/etc/passwd` to confirm the vuln works, then go for the actual target.

The surrounding log context reveals user ID 5 performed both queries, and an auth token was created from an external IP using Python's requests library:

```
msg="User auth token created" tokenID=4 userID=5 clientIP=85.215.144.254 userAgent=python-requests/2.31.0
```

Cross-referencing user ID 5 in the database:
```sql
SELECT login FROM user WHERE id=5;
-- editor2
```

## Key Takeaways
- **CVE-2024-9264** is devastating when `sqlExpressions` is enabled — any user with query permissions gets arbitrary file read
- The `python-requests` user agent is a dead giveaway for scripted attacks vs. normal browser-based Grafana usage
- DuckDB's file I/O functions (`read_blob`, `read_text`, `read_csv`) are the exploitation primitives
- The attack pattern of "read /etc/passwd first, then target file" is a classic indicator of LFI exploitation
