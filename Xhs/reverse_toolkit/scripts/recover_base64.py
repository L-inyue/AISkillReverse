#!/usr/bin/env python3
"""recover_base64.py —— 从「明文字节 + 密文字符串」配对反推自定义 Base64 字母表

逆向自定义 Base64 时的通用方法：
  Base64 编码本质是「每 3 字节明文 → 4 个 6-bit 索引 → 查字母表得到 4 个字符」。
  只要拿到一组 (明文, 密文) 配对，就能按位置反解出每个 6-bit 索引对应的字符，
  多组配对即可补齐 64 字符字母表（通常 3~4 组随机明文就够覆盖全部 64 个索引）。

用法：
  from recover_base64 import recover_alphabet
  alpha = recover_alphabet([
      (b"\\x00\\x01\\x02...", "密文字符串1"),
      (b"...", "密文字符串2"),
  ])
  print(alpha)   # 64 字符字母表字符串
"""
from __future__ import annotations


def _index_stream(data: bytes):
    """按标准 Base64 分组，把明文字节转成 6-bit 索引序列。"""
    n = len(data)
    for i in range(0, n - n % 3, 3):
        u = (data[i] << 16) + (data[i + 1] << 8) + data[i + 2]
        yield u >> 18 & 63
        yield u >> 12 & 63
        yield u >> 6 & 63
        yield u & 63
    rem = n % 3
    if rem == 1:
        r = data[n - 1]
        yield r >> 2
        yield (r << 4) & 63
        # 剩余两个 '=' 填充，跳过
    elif rem == 2:
        r = (data[n - 2] << 8) + data[n - 1]
        yield r >> 10
        yield r >> 4 & 63
        yield (r << 2) & 63
        # 剩余一个 '=' 填充，跳过


def recover_alphabet(pairs) -> str:
    """从 (明文bytes, 密文str) 配对列表反推 64 字符字母表。

    pairs : [(plain_bytes, cipher_str), ...]
    返回  : 64 字符字母表；未能确定的索引用 None 占位（返回里显示为 '?'）。
    """
    table = [None] * 64
    for plain, cipher in pairs:
        if isinstance(plain, str):
            plain = plain.encode("latin-1")
        # 去掉填充，逐个字符对应 6-bit 索引
        cipher_clean = cipher.replace("=", "")
        idxs = list(_index_stream(plain))
        if len(cipher_clean) != len(idxs):
            raise ValueError(
                f"密文长度 {len(cipher_clean)} 与明文索引数 {len(idxs)} 不匹配，"
                "请确认该密文确实是标准 Base64 结构（每 3 字节→4 字符）")
        for idx, ch in zip(idxs, cipher_clean):
            if table[idx] is not None and table[idx] != ch:
                raise ValueError(f"索引 {idx} 冲突：已有 {table[idx]!r}，又出现 {ch!r}")
            table[idx] = ch
    missing = [i for i, c in enumerate(table) if c is None]
    s = "".join(c if c is not None else "?" for c in table)
    return s, missing


if __name__ == "__main__":
    # 用小红书 mns 字母表自测：造一个随机明文，用字母表编码，再反推
    import random
    from crypto_primitives import b64_encode
    alpha = "MfgqrsbcyzPQRStuvC7mn501HIJBo2DEFTKdeNOwxWXYZap89+/A4UVLhijkl63G"
    pairs = []
    rng = random.Random(0)
    for _ in range(4):
        plain = bytes(rng.randrange(256) for _ in range(60))
        pairs.append((plain, b64_encode(plain, alpha)))
    got, missing = recover_alphabet(pairs)
    print("反推字母表:", got)
    print("缺失索引  :", missing)
    print("与真实一致:", got == alpha)
