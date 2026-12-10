#!/usr/bin/env python3
"""vm_disasm.py —— 通用 JSVMP 字节码反汇编器框架

JSVMP 的典型形态：一段 hex/字节码 + 一个解释器 + 一张字符串表。字节码通常是
「1 字节 opcode + 变长操作数」，操作数里常混着「立即数」「寄存器索引」「字符串表索引」。

本脚本提供一个可配置的反汇编器：
  1. 读入 hex 字节码；
  2. 用一张 opcode 表（opcode -> 名称 + 操作数格式）逐条解析；
  3. 配合字符串表把「字符串索引操作数」替换成人类可读的字符串。

关键：opcode 表是逆向过程中逐步「猜 + 验证」出来的，不是一次写全的。脚本的价值是
把「读解释器源码 → 列出每个 opcode 的操作数 → 逐条确认」这个过程固化下来，
而不是直接给你一张对的表（每个目标都不同）。

用法：
  python3 vm_disasm.py bytecode.hex opcodes.json strings.json
"""
from __future__ import annotations
import json
import sys

# 操作数类型：
#   'b' : 1 字节立即数
#   'h' : 2 字节小端
#   'i' : 4 字节小端
#   's' : 字符串表索引（解析为字符串）—— 实际长度由目标 VM 决定，常见 1~2 字节
#   'sn': n 字节字符串表索引，例如 's2' 表示 2 字节索引
import re

_OPSIZE = {"b": 1, "h": 2, "i": 4}


def parse_hex(data: str) -> bytes:
    data = "".join(c for c in data if c not in " \n\r\t")
    return bytes.fromhex(data)


def disasm(bytecode: bytes, opcode_table: dict, strings=None, base=0):
    """按 opcode 表反汇编。返回 [(offset, opcode, 名字, [(操作数类型, 值), ...])]"""
    out = []
    pc = 0
    n = len(bytecode)
    while pc < n:
        op = bytecode[pc]
        off = pc
        pc += 1
        if op not in opcode_table:
            out.append((off, op, "?", []))
            # 未知 opcode：无法知道操作数长度，停下来（需要补表）
            out.append((off, None, "!! 未知 opcode，反汇编在此中断", []))
            break
        name, fmt = opcode_table[op]
        operands = []
        for f in fmt:
            if f in _OPSIZE:
                sz = _OPSIZE[f]
                val = int.from_bytes(bytecode[pc:pc + sz], "little")
                pc += sz
                operands.append((f, val))
            else:
                m = re.match(r"s(\d+)", f)
                if m:
                    sz = int(m.group(1))
                    idx = int.from_bytes(bytecode[pc:pc + sz], "little")
                    pc += sz
                    val = strings[idx] if strings and 0 <= idx < len(strings) else f"<str#{idx}>"
                    operands.append((f, val))
                else:
                    operands.append((f, "?"))
        out.append((off, op, name, operands))
    return out


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def main():
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(1)
    bytecode = parse_hex(open(sys.argv[1]).read())
    opcodes = load_json(sys.argv[2])   # { "68": ["readloc", ["b"]], ... }  键可以是字符串/数字
    opcodes = {int(k): v for k, v in opcodes.items()}
    strings = None
    if len(sys.argv) >= 4:
        strings = load_json(sys.argv[3])
        if isinstance(strings, dict):
            strings = strings.get("strings", strings.get("table", None))
    for off, op, name, ops in disasm(bytecode, opcodes, strings):
        desc = ", ".join(f"{t}={v}" for t, v in ops)
        print(f"@{off:5d}  {name:14s} {desc}")


if __name__ == "__main__":
    main()
