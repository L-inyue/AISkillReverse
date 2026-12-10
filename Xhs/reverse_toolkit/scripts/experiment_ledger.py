#!/usr/bin/env python3
"""experiment_ledger.py —— 加密参数逆向的对照实验台账

逆向中「服务器到底校验哪个参数」是最容易误判的地方（本次小红书逆向就误判了 K1：
引导接口不校验 → 误以为业务接口也不校验）。本脚本用「单变量对照实验」来收敛结论：

对每个可疑参数做一组消融：
  真值 / 同长度随机值 / 空串 / 删掉键名 / 同格式伪造值
每组只改一个变量，记录真实返回（200/406/461/空数据/错误码），最后按规则归类。

关键纪律（写进结果，避免自欺）：
  1. 先有控制组（真实路径此刻成立），再测候选；控制组失败 = 停止归因。
  2. 单变量要回读实际发出的请求，核对确实只改了声称的变量。
  3. not_sent / transport_error / rejected / accepted / target_ok 分开记，超时不是拒绝。
  4. 引导接口不校验 ≠ 业务接口不校验；结论必须带「接口 + 版本 + 日期」范围。

用法见 main()。
"""
from __future__ import annotations
import json
import time


class ExperimentLedger:
    def __init__(self, target: str):
        self.target = target          # 例如 "/api/sns/web/v2/comment/page"
        self.control = None           # 控制组结果（真实路径）
        self.rows = []

    def set_control(self, status, note=""):
        self.control = {"status": status, "note": note, "at": time.time()}

    def add(self, field, variant, status, note="", request_dump=None):
        """记录一条单变量消融。variant ∈ true/random/empty/removed/forged。"""
        self.rows.append({
            "field": field, "variant": variant, "status": status,
            "note": note, "request_dump": request_dump, "at": time.time(),
        })

    def classify(self):
        """按结果归类每个字段的校验性质。"""
        out = {}
        for r in self.rows:
            f = r["field"]
            out.setdefault(f, {}).setdefault(r["variant"], r["status"])
        summary = {}
        for f, variants in out.items():
            true_ok = variants.get("true") in (200, "accepted", "target_ok")
            random_ok = variants.get("random") in (200, "accepted", "target_ok")
            empty_ok = variants.get("empty") in (200, "accepted", "target_ok")
            removed_ok = variants.get("removed") in (200, "accepted", "target_ok")
            if true_ok and random_ok and removed_ok:
                verdict = "不校验（可随机/删除）"
            elif true_ok and not random_ok:
                verdict = "校验具体值（可能是固定常量或指纹派生，需进一步区分）"
            elif true_ok and random_ok and not empty_ok:
                verdict = "校验存在性/格式（非空即过）"
            elif not true_ok:
                verdict = "控制组即失败，停止归因"
            else:
                verdict = "待定"
            summary[f] = {"variants": variants, "verdict": verdict}
        return summary

    def to_json(self):
        return json.dumps({"target": self.target, "control": self.control,
                           "rows": self.rows, "summary": self.classify()},
                          ensure_ascii=False, indent=2)


def main():
    import argparse
    p = argparse.ArgumentParser(description="对照实验台账")
    p.add_argument("--target", required=True, help="接口路径")
    p.add_argument("--out", default="experiment.json", help="输出文件")
    args = p.parse_args()

    led = ExperimentLedger(args.target)
    # 示例：填写真实测试结果
    led.set_control(200, "真实浏览器签名")
    led.add("K1", "true", 200)
    led.add("K1", "random", 406, "业务接口会校验固定 K1")
    led.add("env[1]", "random", 200, "服务器不校验 env 具体值")
    led.add("b1", "removed", 200, "b1 可空")
    print(led.to_json())
    open(args.out, "w", encoding="utf-8").write(led.to_json())
    print(f"已写入 {args.out}")


if __name__ == "__main__":
    main()
