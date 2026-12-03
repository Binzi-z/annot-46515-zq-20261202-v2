"""规模测试：一条范围修订实际变化的边界数（大位宽、不逐点扫描）。

钉死的测量值来自 ``release_checker.scale`` 的精确边界台账 diff：

- 单序列 gamma(q=4096) 修订上界 100000 -> 104096：恰好 3 条边界
  记录变化（阈值界移动 1、旧取整跳变 J25 消失、新取整跳变 J26 出现）；
- 全规模序列集（7 条）汇总：27 条边界记录变化，且 W=17..256 恒定；
- W=20 朴素逐码扫描的误放行码数与符号枚举的码字界计数完全一致。
"""

from __future__ import annotations

import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from release_checker.engine import analyze_sequence  # noqa: E402
from release_checker.scale import (  # noqa: E402
    HI_V1, HI_V2, SCALE_SEQUENCES, build_scale_policy, diff_boundaries,
    measure_revision, naive_integer_code_scan, revise_safe_hi, width_sweep,
)


class TestSingleRangeRevisionBoundaryCount(unittest.TestCase):
    def test_gamma_only_revision_changes_exactly_three_boundaries(self):
        p1 = build_scale_policy(width=128, hi=HI_V1, revision="v1",
                                sequences=[["gamma"]])
        p2 = revise_safe_hi(p1, HI_V2, "v2")
        a1 = analyze_sequence(p1, ["gamma"])
        a2 = analyze_sequence(p2, ["gamma"])
        diff = diff_boundaries(a1.boundaries, a2.boundaries)

        self.assertEqual(diff["changed_count"], 3)
        self.assertEqual(diff["moved_count"], 1)
        self.assertEqual(diff["added_count"], 1)
        self.assertEqual(diff["removed_count"], 1)

        moved = diff["moved"][0]
        self.assertEqual(moved["bid"], "safe:hi")
        self.assertEqual((moved["from"], moved["to"]), (HI_V1, HI_V2))

        self.assertEqual([r["bid"] for r in diff["removed"]],
                         ["gamma:stage0:gamma:J25"])
        self.assertEqual(diff["removed"][0]["coord"], "100352")
        self.assertEqual([r["bid"] for r in diff["added"]],
                         ["gamma:stage0:gamma:J26"])
        self.assertEqual(diff["added"][0]["coord"], "104448")

        # 修订前后的旗舰误放行区间（手算）
        r1 = a1.regions[0]
        self.assertEqual((str(r1.lo), str(r1.hi)), (HI_V1, "100352"))
        self.assertEqual(r1.code_range, (100001, 100351))
        self.assertEqual(r1.winner_source, "gamma")
        r2 = a2.regions[0]
        self.assertEqual((str(r2.lo), str(r2.hi)), (HI_V2, "104448"))
        self.assertEqual(r2.code_range, (104097, 104447))


class TestPolicyWideRevisionMeasurement(unittest.TestCase):
    def test_measure_revision_pinned_counts_and_fast(self):
        t0 = time.perf_counter()
        report = measure_revision(width=128)
        elapsed = time.perf_counter() - t0

        self.assertEqual(report["changed_boundary_count"], 27)
        d = report["boundary_diff"]
        self.assertEqual((d["moved_count"], d["added_count"], d["removed_count"]),
                         (7, 10, 10))

        per_seq = {row["sequence"]: row["changed_count"]
                   for row in report["per_sequence"]}
        self.assertEqual(per_seq, {
            "alpha": 5,
            "beta": 3,
            "gamma": 3,
            "gamma·beta": 3,
            "beta·gamma": 5,
            "gamma·gamma": 3,
            "alpha·gamma·beta": 5,
        })
        self.assertEqual(set(per_seq.keys()), {"·".join(s) for s in SCALE_SEQUENCES})

        # 大位宽下枚举+证书+复核仍应秒级完成（不允许退化为扫描）
        self.assertLess(elapsed, 10.0)
        self.assertEqual(report["v1"]["certificates_verified_ok"],
                         report["v1"]["certificates"])
        self.assertEqual(report["v2"]["certificates_verified_ok"],
                         report["v2"]["certificates"])
        # W=128 码字空间 2^128，但边界台账仅几十条
        self.assertLess(d["old_total"], 100)

    def test_boundary_count_invariant_across_bit_widths(self):
        sweep = width_sweep(widths=(17, 20, 32, 64, 128, 256))
        counts = {row["changed_boundary_count"] for row in sweep}
        self.assertEqual(counts, {27})
        totals = {row["old_boundary_total"] for row in sweep}
        self.assertEqual(totals, {47})
        for row in sweep:
            self.assertLess(row["enumerate_seconds"], 2.0)

    def test_naive_scan_matches_symbolic_code_counts_w20(self):
        policy = build_scale_policy(width=20, hi=HI_V1, revision="v1")
        naive = naive_integer_code_scan(policy)
        self.assertEqual(naive["codes_scanned"], 1 << 20)

        symbolic = {}
        for seq in policy.sequences:
            analysis = analyze_sequence(policy, seq)
            count = sum(r.code_range[1] - r.code_range[0] + 1
                        for r in analysis.regions if r.code_range is not None)
            symbolic["·".join(seq)] = count
        self.assertEqual(symbolic, naive["sequences"])
        # 手算锚点：gamma 区间 [100001,100351] 共 351 个码字
        self.assertEqual(naive["sequences"]["gamma"], 351)


if __name__ == "__main__":
    unittest.main(verbosity=2)
