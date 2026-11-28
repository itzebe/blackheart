import base64, struct
def crc16(data: bytes) -> bytes:
    poly=0x1021; reg=0
    for b in data:
        reg ^= b<<8
        for _ in range(8):
            reg = ((reg<<1) ^ poly) & 0xffff if reg & 0x8000 else (reg<<1)&0xffff
    return struct.pack('>H', reg)
def addr(wc=0, acct=b'\x11'*32):
    tag = 0x11 if wc==0 else 0x51
    payload = bytes([tag, wc & 0xff]) + acct
    return base64.urlsafe_b64encode(payload + crc16(payload)).decode().rstrip('=')
if __name__=='__main__':
    a=addr(0, bytes.fromhex('11'*32)); print(a)
    b=addr(0, bytes.fromhex('22'*32)); print(b)
