from pwn import *
import string

context.arch = "amd64"

elf = ELF("/home/kali/CTF_Project/binaries/signals/signals", checksec=False)
code = bytearray(elf.read(elf.symbols["code"], 0x1e79))

# Opcode cố định ở đầu mỗi khối trung gian: 48 8d 05 (lea rax, [rip + rel32])
KNOWN_OPCODE = b"\x48\x8d\x05"

cur_offset = 0x415
flag = ""

while True:
    # Lấy 1 byte đang bị mã hóa tại đầu khối hiện tại XOR với 0x48 để suy ra ký tự flag
    key = code[cur_offset] ^ KNOWN_OPCODE[0]
    dec_block = xor(code[cur_offset:cur_offset + 0x1d], bytes([key]))

    # Kiểm tra xem khối giải mã có khớp 3 byte opcode chuẩn (48 8d 05) của khối trung gian không
    if dec_block.startswith(KNOWN_OPCODE):
        code[cur_offset:cur_offset + 0x1d] = dec_block
        flag += chr(key)
        # Tính địa chỉ khối kế tiếp từ rel32 (4 byte ngay sau 48 8d 05)
        rel32 = u32(dec_block[3:7], sign="signed")
        cur_offset = cur_offset + 7 + rel32
    else:
        # Đã chạm tới khối cuối cùng (không bắt đầu bằng lea rax, [rip + ...])
        print(f"[+] Recovered prefix: {flag}")
        break
