from pwn import *

elf = ELF("/home/kali/CTF_Project/binaries/signals/signals", checksec=False)

code = elf.read(elf.symbols["code"], 0x1e79)

dec1 = xor(code[0x415:0x415+0x1d], b"u") # 0x104435 - 0x104020 = 0x415

print(disasm(dec1, arch="amd64"))
