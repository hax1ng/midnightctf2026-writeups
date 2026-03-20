from pwn import *

r = remote('dyn-01.midnightflag.fr', 12985)

# Elkies (1988) counterexample to Euler's sum of powers conjecture:
# 2682440^4 + 15365639^4 + 18796760^4 = 20615673^4
#
# Mapping to challenge variables (with constraint 🌆 < 0, 🚀 > 👾 > 🤖 > 🌆):
# 👾 = 18796760, 🤖 = 15365639, 🌆 = -2682440, 🚀 = 20615673

r.recvuntil(b'Enter the value of')
r.sendline(b'18796760')       # 👾
r.recvuntil(b'Enter the value of')
r.sendline(b'15365639')       # 🤖
r.recvuntil(b'Enter the value of')
r.sendline(b'-2682440')       # 🌆
r.recvuntil(b'Enter the value of')
r.sendline(b'20615673')       # 🚀

print(r.recvall(timeout=5).decode())
