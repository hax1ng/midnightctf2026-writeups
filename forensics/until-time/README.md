# Until Time

**Category:** Forensics | **Difficulty:** Hard | **Flag:** `MCTF{0c36d68f917bff1b834d84d63d49177a886692ed78985268cbff8857b41b6f86}`

## TL;DR
Analyze a network capture to reconstruct a Timeroasting attack against an Active Directory domain. The attacker enumerated accounts via RID brute force, then used MS-SNTP Timeroasting to crack a machine account password, leading to DCSync.

## What We're Given
A single PCAP file containing network traffic from a fully compromised AD domain. The challenge description tells us a DCSync was detected at 23:59 from a Tier 0 account. We need to identify the attacker's IP, the compromised account's SID/name/password, and the attack name.

## The Attack Chain

### Step 1: RID Brute Force via LSARPC
The attacker authenticates as Guest and repeatedly calls `lsa_LookupSids` with sequential RIDs from 1000-1150. This reveals domain accounts including NODE18$ (RID 1108).

### Step 2: Timeroasting (MS-SNTP)
After enumeration, the attacker sends 151 NTP client requests to the DC, each with a different Key ID corresponding to a discovered RID. The DC authenticates NTP responses using a MAC computed with the computer account's NT hash: `MAC = MD5(NT_Hash || NTP_response_body)`.

The DC responds for computer accounts only:
- RID 1001 (NODE13$) — MAC: `b2b55b6a8ebb307daf2bab056c063e65`
- RID 1108 (NODE18$) — MAC: `d7d0422d66705c6189c1d20aed76baa4`

### Step 3: Cracking the NTP MAC
For computer accounts, the password often matches the hostname (lowercase, without `$`):

```python
import hashlib
ntp_body = bytes.fromhex("1c0111e9...")  # 48 bytes from NTP response
password = "node18"
nt_hash = hashlib.new('md4', password.encode('utf-16-le')).digest()
mac = hashlib.md5(nt_hash + ntp_body).hexdigest()
# Matches d7d0422d66705c6189c1d20aed76baa4!
```

**NODE18$ password: `node18`**

### Step 4: DCSync
With compromised credentials, the attacker authenticates as T0M_emma.laurent (a Tier 0 account) and performs DCSync via DRSUAPI (`DsGetNCChanges`), extracting all domain secrets.

## Building the Flag

```bash
echo "198.51.100.16:S-1-5-21-1882759333-3627485906-1302042717-1108;NODE18\$;node18;Timeroasting" | sha256sum
# 0c36d68f917bff1b834d84d63d49177a886692ed78985268cbff8857b41b6f86
```

## Key Takeaways
- **Timeroasting** abuses MS-SNTP to extract password-equivalent hashes for computer accounts without authentication
- Computer account passwords often match their hostname (lowercase, no `$`)
- MS-SNTP MACs crack ~10x faster than Kerberos TGS-REP hashes since it's just MD5(MD4(password) || salt)
- The challenge title "Until Time" was a hint pointing to time-based (NTP) attacks
