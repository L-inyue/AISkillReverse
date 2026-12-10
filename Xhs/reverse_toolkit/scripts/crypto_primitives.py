#!/usr/bin/env python3
"""crypto_primitives.py —— Web 加密参数逆向中最常见的原语标准实现

逆向加密参数时，识别出原语后可以用这里的最小实现做「黑盒输入输出比对」，
确认目标是否用了该原语、常数是否被魔改。

覆盖：
  - RC4（流密码，识别特征：全零输入能拿到 keystream）
  - XXTEA（分组加密，注意 delta 常数可能是魔改值）
  - ARX 哈希（Add-Rotate-Xor，识别特征：只有 +/<<< /^ 三种运算）
  - 自定义 Base64（识别特征：非标准字母表，可通过明文/密文配对反推）

所有函数只依赖标准库，可直接 import 到分析脚本里。
"""
from __future__ import annotations


# ============================================================================
# RC4
# ============================================================================
def rc4_ksa(key: bytes) -> list:
    """RC4 密钥调度，返回 256 字节 S 盒（0..255 的排列）。"""
    S = list(range(256))
    j = 0
    L = len(key)
    for i in range(256):
        j = (j + S[i] + key[i % L]) & 0xFF
        S[i], S[j] = S[j], S[i]
    return S


def rc4_prga(S: list, n: int) -> bytes:
    """RC4 伪随机流生成，返回 n 字节 keystream。"""
    S = S[:]  # 复制，避免污染原 S 盒
    i = j = 0
    out = bytearray()
    for _ in range(n):
        i = (i + 1) & 0xFF
        j = (j + S[i]) & 0xFF
        S[i], S[j] = S[j], S[i]
        out.append(S[(S[i] + S[j]) & 0xFF])
    return bytes(out)


def rc4_crypt(key: bytes, data: bytes) -> bytes:
    """RC4 加密/解密（对称）。"""
    return bytes(a ^ b for a, b in zip(data, rc4_prga(rc4_ksa(key), len(data))))


# ============================================================================
# XXTEA（标准 delta 0x9E3779B9 + 可覆盖魔改 delta）
# ============================================================================
_MASK32 = 0xFFFFFFFF
_DELTA = 0x9E3779B9


def _mx(z, y, total, key, p, e):
    return (((z >> 5) ^ (y << 2)) + ((y >> 3) ^ (z << 4))) ^ ((total ^ y) + (key[(p & 3) ^ e] ^ z))


def xxtea_encrypt(data: bytes, key: bytes, delta: int = _DELTA) -> bytes:
    """标准 XXTEA 加密。data 会按 4 字节对齐（不足补零）。"""
    n = (len(data) + 3) // 4
    if n < 2:
        n = 2
    v = [int.from_bytes(data[i * 4:(i + 1) * 4].ljust(4, b"\x00"), "little") for i in range(n)]
    k = [int.from_bytes(key[i * 4:(i + 1) * 4].ljust(4, b"\x00"), "little") for i in range(4)]
    total, q, z = 0, 6 + 52 // n, v[n - 1]
    for _ in range(q):
        total = (total + delta) & _MASK32
        e = (total >> 2) & 3
        for p in range(n - 1):
            y = v[p + 1]
            v[p] = (v[p] + _mx(z, y, total, k, p, e)) & _MASK32
            z = v[p]
        y = v[0]
        v[n - 1] = (v[n - 1] + _mx(z, y, total, k, n - 1, e)) & _MASK32
        z = v[n - 1]
    return b"".join(x.to_bytes(4, "little") for x in v)


def xxtea_decrypt(data: bytes, key: bytes, delta: int = _DELTA) -> bytes:
    """标准 XXTEA 解密。"""
    n = len(data) // 4
    if n < 2:
        return data
    v = [int.from_bytes(data[i * 4:(i + 1) * 4], "little") for i in range(n)]
    k = [int.from_bytes(key[i * 4:(i + 1) * 4].ljust(4, b"\x00"), "little") for i in range(4)]
    total, q, z = (_DELTA * (6 + 52 // n)) & _MASK32 if False else (delta * (6 + 52 // n)) & _MASK32, 6 + 52 // n, 0
    # 标准实现用 total = delta * (6 + 52/n)，下面按轮数正确计算
    total = (delta * (6 + 52 // n)) & _MASK32
    y = v[0]
    for _ in range(q):
        e = (total >> 2) & 3
        for p in range(n - 1, 0, -1):
            z = v[p - 1]
            v[p] = (v[p] - _mx(z, y, total, k, p, e)) & _MASK32
            y = v[p]
        z = v[n - 1]
        v[0] = (v[0] - _mx(z, y, total, k, 0, e)) & _MASK32
        y = v[0]
        total = (total - delta) & _MASK32
    return b"".join(x.to_bytes(4, "little") for x in v)


# ============================================================================
# ARX 哈希（示例：小红书的 _dsf，16 字节；可按实际魔改）
# ============================================================================
def _rol32(x: int, r: int) -> int:
    return ((x & _MASK32) << (r & 31) | (x & _MASK32) >> ((32 - r) & 31)) & _MASK32


def arx_hash_dsf(data: bytes) -> bytes:
    """小红书 _dsf 16 字节 ARX 哈希（示例）。识别 ARX 后可按同法复现。"""
    n = len(data)
    s0, s1, s2, s3 = 1831565813, 461845907, 2246822507, 3266489909
    s0 = (s0 ^ n) & _MASK32
    s1 = (s1 ^ (n << 8)) & _MASK32
    s2 = (s2 ^ (n << 16)) & _MASK32
    s3 = (s3 ^ (n << 24)) & _MASK32
    i = 0
    while i + 8 <= n:
        v0 = int.from_bytes(data[i:i + 4], "little")
        v1 = int.from_bytes(data[i + 4:i + 8], "little")
        s0 = _rol32((s0 + v0) ^ s2, 7)
        s1 = _rol32((v0 ^ s1) + s3, 11)
        s2 = _rol32((s2 + v1) ^ s0, 13)
        s3 = _rol32((s3 ^ v1) + s1, 17)
        i += 8
    if i + 4 <= n:
        v0 = int.from_bytes(data[i:i + 4], "little")
        s0 = _rol32(s0 + v0, 5) ^ s2
        s1 = _rol32(s1 ^ v0, 9) + s0
        s2 = s2 ^ _rol32(v0, 11)
        s3 = _rol32(s3 + s1 + v0, 15)
        i += 4
    while i < n:
        b = data[i]
        s0 = _rol32(s0 ^ b, 3)
        s1 = _rol32(s1 + b, 5)
        s2 = s2 ^ _rol32(s3 + b, 7)
        s3 = _rol32(s3 + s0 + b, 9)
        i += 1
    s0 = (s0 ^ n) & _MASK32
    s1 = (s1 ^ s0) & _MASK32
    s2 = (s2 + s1) & _MASK32
    s3 = (s3 ^ s2) & _MASK32
    s0, s1, s2, s3 = _rol32(s0, 9), _rol32(s1, 13), _rol32(s2, 17), _rol32(s3, 19)
    s0, s1, s2, s3 = (s0 + s2) & _MASK32, (s1 ^ s3) & _MASK32, (s2 + s0) & _MASK32, (s3 ^ s1) & _MASK32
    return (s0.to_bytes(4, "little") + s1.to_bytes(4, "little")
            + s2.to_bytes(4, "little") + s3.to_bytes(4, "little"))


# ============================================================================
# 自定义 Base64（编码/解码）
# ============================================================================
def b64_encode(data: bytes, alphabet: str) -> str:
    """用任意 64 字符字母表做 Base64 编码。"""
    assert len(set(alphabet)) == 64, "字母表必须 64 个不重复字符"
    out = []
    n = len(data)
    for i in range(0, n - n % 3, 3):
        u = (data[i] << 16) + (data[i + 1] << 8) + data[i + 2]
        out += [alphabet[u >> 18 & 63], alphabet[u >> 12 & 63],
                alphabet[u >> 6 & 63], alphabet[u & 63]]
    rem = n % 3
    if rem == 1:
        r = data[n - 1]
        out += [alphabet[r >> 2], alphabet[(r << 4) & 63], "=", "="]
    elif rem == 2:
        r = (data[n - 2] << 8) + data[n - 1]
        out += [alphabet[r >> 10], alphabet[r >> 4 & 63], alphabet[(r << 2) & 63], "="]
    return "".join(out)


def b64_decode(s: str, alphabet: str) -> bytes:
    """用任意 64 字符字母表做 Base64 解码。"""
    rev = {c: i for i, c in enumerate(alphabet)}
    s = s.replace("=", "")
    buf = nb = 0
    out = bytearray()
    for c in s:
        if c not in rev:
            continue
        buf = (buf << 6) | rev[c]
        nb += 6
        if nb >= 8:
            nb -= 8
            out.append((buf >> nb) & 0xFF)
    return bytes(out)


if __name__ == "__main__":
    # 自检
    assert rc4_crypt(b"Key", rc4_crypt(b"Key", b"Plaintext")) == b"Plaintext", "RC4 对称性"
    k = bytes(range(16))
    data = b"Hello XXTEA " + bytes(range(8))
    assert xxtea_decrypt(xxtea_encrypt(data, k), k) == data, "XXTEA 往返"
    assert b64_decode(b64_encode(bytes(range(64)), "MfgqrsbcyzPQRStuvC7mn501HIJBo2DEFTKdeNOwxWXYZap89+/A4UVLhijkl63G"),
                      "MfgqrsbcyzPQRStuvC7mn501HIJBo2DEFTKdeNOwxWXYZap89+/A4UVLhijkl63G") == bytes(range(64)), "b64 往返"
    print("crypto_primitives 自检通过")
