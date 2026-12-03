"""规模测试入口：一条范围修订实际变化的边界数测量。

运行（Windows Python，标准库）：

    python tools\\scale_bench.py

产出 ``artifacts/scale_report.json`` 并打印：
1. W=128 下 v1→v2 单条安全区间上界修订的边界台账 diff（核心指标）；
2. W=17..256 的位宽扫描，证明变化边界数与耗时不随位宽/码字空间增长；
3. W=20 的朴素逐码扫描计时（O(2^W)）作为“不逐点扫描”的对照。
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from release_checker.scale import (  # noqa: E402
    HI_V1, HI_V2, SCALE_SEQUENCES, build_scale_policy, measure_revision,
    naive_integer_code_scan, width_sweep,
)


def main() -> int:
    print("=" * 78)
    print("规模测试：对一条范围修订（Safe 上界 %s -> %s，右闭）测量实际变化边界数"
          % (HI_V1, HI_V2))
    print("=" * 78)

    report = measure_revision(width=128)
    d = report["boundary_diff"]
    print(f"\n[W=128] 边界台账：v1={d['old_total']} 条 -> v2={d['new_total']} 条")
    print(f"  实际变化边界数 changed_count = {d['changed_count']} "
          f"（移动 {d['moved_count']} / 新增 {d['added_count']} / 消失 {d['removed_count']}）")
    for m in d["moved"]:
        print(f"    MOVED  {m['seqkey']:22s} {m['bid']:34s} {m['from']} -> {m['to']}")
    for a in d["added"]:
        print(f"    ADDED  {a['seqkey']:22s} {a['bid']:34s} @ {a['coord']}")
    for r in d["removed"]:
        print(f"    REMOVED{r['seqkey']:22s} {r['bid']:34s} @ {r['coord']}")
    print("\n  按序列：")
    for row in report["per_sequence"]:
        print(f"    {row['sequence']:26s} changed={row['changed_count']:2d} "
              f"(A{row['added']} R{row['removed']} M{row['moved']})  "
              f"边界 {row['old_boundaries']}->{row['new_boundaries']}")
    print(f"\n  v1 误放行区间 {report['v1']['bad_regions']} 张证书 "
          f"{report['v1']['certificates_verified_ok']}/{report['v1']['certificates_verified_ok']} 复核通过；"
          f"v2 误放行区间 {report['v2']['bad_regions']} 张")
    print("  耗时(秒):", report["timing_seconds"])

    print("\n[位宽扫描] 同一修订在不同 W 下：")
    sweep = width_sweep()
    print(f"    {'W':>4} {'码字空间':>10} {'变化边界':>8} {'边界总数':>10} {'枚举秒':>10}")
    for row in sweep:
        print(f"    {row['width']:>4} {row['code_space_size']:>10} "
              f"{row['changed_boundary_count']:>8} {row['old_boundary_total']:>10} "
              f"{row['enumerate_seconds']:>10.4f}")

    print("\n[朴素逐码扫描对照] W=20 ...")
    naive = naive_integer_code_scan(build_scale_policy(width=20, hi=HI_V1, revision="v1"))
    print(f"  扫描 {naive['codes_scanned']:,} 码字 × {len(SCALE_SEQUENCES)} 序列，"
          f"耗时 {naive['seconds']}s；各序列误放行码数: {naive['sequences']}")
    naive["note"] = "纯 Python 整数逐码扫描；W=128 时码字空间 2^128，不可行。"

    out_dir = ROOT / "artifacts"
    out_dir.mkdir(exist_ok=True)
    payload = {
        "scale_revision_report": report,
        "width_sweep": sweep,
        "naive_scan_w20": naive,
    }
    out_path = out_dir / "scale_report.json"
    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n",
                        encoding="utf-8")
    print(f"\n报告已写出: {out_path}")
    print("=" * 78)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
