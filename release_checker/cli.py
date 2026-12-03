"""命令行入口：

    python -m release_checker.cli --spec specs/synthetic_policy.json --out artifacts

读取 UTF-8 JSON 策略 -> 精确枚举全部误放行区间 -> 逐张证书 + 独立复核
-> 写出 report.json / certificates/*.json / certificates.jsonl /
verification.json。
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .certify import write_certificates
from .model import load_policy


def main(argv: list[str] | None = None) -> int:
    # Windows 控制台可能是 cp936/管道编码，统一 UTF-8 输出，避免中文报错
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass

    parser = argparse.ArgumentParser(
        prog="release_checker",
        description="合成离线发布策略：精确枚举误放行输入区间并出证书（纯标准库）",
    )
    parser.add_argument("--spec", required=True, help="策略 JSON 路径")
    parser.add_argument("--out", default="artifacts", help="产物输出目录")
    args = parser.parse_args(argv)

    spec_path = Path(args.spec)
    if not spec_path.is_absolute():
        spec_path = Path.cwd() / spec_path
    policy = load_policy(spec_path)

    certs, verifications, report = write_certificates(policy, Path(args.out))

    print("=" * 72)
    print(f"策略: {policy.name}（revision={policy.revision}, W={policy.width}）")
    print(f"阈值真实区间: {policy.safe_interval.notation()}")
    print(f"审查签章序列: {len(policy.sequences)} 条；来源: "
          f"{', '.join(s.id + '=' + str(s.tick) for s in policy.sources.values())}")
    print("-" * 72)
    for row in report["per_sequence"]:
        print(
            f"  序列 {row['sequence']!s:28} 有效链={row['effective_sequence']} "
            f"断点={row['breakpoint_count']:3d} 误放行区间={row['bad_region_count']:2d} "
            f"（码字级 {row['code_level_certificate_count']} / 纯边界细条 "
            f"{row['real_sliver_certificate_count']}）"
        )
    print("-" * 72)
    s = report["summary"]
    print(f"证书 {s['certificates']} 张；独立复核通过 "
          f"{s['certificates_verified_ok']}/{s['certificates']}；"
          f"边界台账记录 {s['total_boundary_records']} 条")
    out_dir = Path(args.out)
    print(f"产物目录: {out_dir.resolve()}")
    print("  - report.json")
    print("  - certificates.jsonl")
    print("  - verification.json")
    print("  - certificates/CERT-*.json")
    print("=" * 72)

    failed = [v for v in verifications if not v["ok"]]
    return 1 if failed else 0


if __name__ == "__main__":
    raise SystemExit(main())
