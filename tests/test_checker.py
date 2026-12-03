"""独立小穷举测试：验证精确区间检查器与逐点穷举预言机完全一致。

覆盖题面要求的三个独立维度：
1. 重复签章（含同一来源多次复合、顺序改变保密结论的手构见证）；
2. 一致性偏移（per-source offset 扫描 + 断点精确平移）；
3. 同刻覆盖（异源同刻度的 last 覆盖 vs compose 复合对照）。

另含：三模式取整原语、证书字段/复核/防篡改、随仓库策略的旗舰见证、
以及有理点阵全扫（覆盖无整数码字的边界细条）。

运行：``python -m unittest discover -s tests -v``（仓库根目录）
或 ``python tests/test_checker.py``。
"""

from __future__ import annotations

import json
import sys
import unittest
from fractions import Fraction
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from release_checker.certify import (  # noqa: E402
    build_all_certificates, build_certificate, verify_certificate,
)
from release_checker.engine import (  # noqa: E402
    analyze_sequence, evaluate_trace, jump_records_for_target,
    region_code_range,
)
from release_checker.exact import RealInterval, fmt, fr, quantize_index  # noqa: E402
from release_checker.model import Policy, SourceSpec, load_policy, normalize_sequence  # noqa: E402
from release_checker.oracle import brute_force_codes, oracle_is_bad  # noqa: E402

SPEC_PATH = ROOT / "specs" / "synthetic_policy.json"


def engine_code_set(policy: Policy, seq: list[str]) -> set[int]:
    """从引擎枚举区间的码字界展开出误放行码字集合（仅测试中小 W 使用）。"""
    analysis = analyze_sequence(policy, seq)
    codes: set[int] = set()
    for region in analysis.regions:
        if region.code_range is not None:
            lo, hi = region.code_range
            codes.update(range(lo, hi + 1))
    return codes


def engine_bad_at(policy: Policy, seq: list[str], v: Fraction) -> bool:
    """引擎枚举的极大区间是否在精确点 v 上判定为误放行（含闭开性）。"""
    analysis = analyze_sequence(policy, seq)
    for region in analysis.regions:
        interval = RealInterval(region.lo, region.hi,
                                region.lo_closed, region.hi_closed)
        if interval.contains(v):
            return True
    return False


def make_policy(width=5, sources=None, safe=None, sequences=None,
                override="last", name="test") -> Policy:
    return Policy(
        name=name,
        width=width,
        domain=RealInterval(Fraction(0), Fraction((1 << width) - 1), True, True),
        safe_interval=safe or RealInterval(Fraction(0), Fraction(16), True, True),
        sources=sources or {},
        sequences=sequences or [],
        same_tick_override=override,
    )


class TestQuantizerPrimitives(unittest.TestCase):
    def test_half_up_ties_and_grid(self):
        q = Fraction(4)
        self.assertEqual(quantize_index(Fraction(2), q, "half_up"), 1)   # 决胜向上
        self.assertEqual(quantize_index(Fraction(1), q, "half_up"), 0)
        self.assertEqual(quantize_index(Fraction(3), q, "half_up"), 1)
        self.assertEqual(quantize_index(Fraction(4), q, "half_up"), 1)

    def test_half_even_tie_parity(self):
        q = Fraction(2)
        # z=1 是 0/1 之间决胜：索引 0(偶) 与 1(奇) -> 取 0
        self.assertEqual(quantize_index(Fraction(1), q, "half_even"), 0)
        # z=3 是 1/2 之间决胜：取偶数索引 2
        self.assertEqual(quantize_index(Fraction(3), q, "half_even"), 2)

    def test_half_down_tie(self):
        q = Fraction(2)
        self.assertEqual(quantize_index(Fraction(1), q, "half_down"), 0)
        self.assertEqual(quantize_index(Fraction(3), q, "half_down"), 1)

    def test_floor_ceil(self):
        q = Fraction(2)
        self.assertEqual(quantize_index(Fraction(1, 2), q, "floor"), 0)
        self.assertEqual(quantize_index(Fraction(2), q, "floor"), 1)
        self.assertEqual(quantize_index(Fraction(1, 2), q, "ceil"), 1)
        self.assertEqual(quantize_index(Fraction(2), q, "ceil"), 1)

    def test_offset_shifts_jump_coordinates(self):
        src0 = SourceSpec(id="s", name="s0", tick="2", rounding="half_up", offset="0")
        src1 = SourceSpec(id="s", name="s1", tick="2", rounding="half_up", offset="1")
        j0 = jump_records_for_target(src0, Fraction(20), 0, "k")
        j1 = jump_records_for_target(src1, Fraction(20), 0, "k")
        self.assertEqual({j.coord for j in j0}, {Fraction(19), Fraction(21)})
        # 偏移 +1 使所有跳变坐标精确左移 1
        self.assertEqual({j.coord for j in j1}, {Fraction(18), Fraction(20)})

    def test_code_range_closure_conversion(self):
        # (100, 102) 开两端 -> 整数码 101
        self.assertEqual(region_code_range(Fraction(100), Fraction(102),
                                           False, False, 8), (101, 101))
        # [100, 102] 闭两端 -> 100..102
        self.assertEqual(region_code_range(Fraction(100), Fraction(102),
                                           True, True, 8), (100, 102))
        # (100, 101) 开两端 -> 无整数码
        self.assertIsNone(region_code_range(Fraction(100), Fraction(101),
                                           False, False, 8))
        # 右开区间 [0, 20) 在整数阈值 20 处排除 20
        self.assertEqual(region_code_range(Fraction(0), Fraction(20),
                                           True, False, 5), (0, 19))


class TestShippedPolicyFlagshipWitnesses(unittest.TestCase):
    """随仓库的合成策略 W=8，手算旗舰见证 + 全证书复核。"""

    @classmethod
    def setUpClass(cls):
        cls.policy = load_policy(SPEC_PATH)
        cls.enum, cls.certs = build_all_certificates(cls.policy)
        cls.verifs = [verify_certificate(cls.policy, c) for c in cls.certs]

    def test_all_certificates_verify(self):
        self.assertEqual(len(self.certs), len(self.policy.sequences))
        failed = [v for v in self.verifs if not v["ok"]]
        self.assertEqual(failed, [], msg=json.dumps(failed, ensure_ascii=False))

    def test_gamma_single_code_101_certificate(self):
        cert = next(c for c in self.certs if c["sequence"]["raw"] == ["gamma"])
        vb = cert["value_bounds"]
        ri = vb["real_interval"]
        self.assertEqual((ri["lo"], ri["hi"], ri["lo_inclusive"],
                          ri["hi_inclusive"]), ("100", "102", False, False))
        self.assertEqual(vb["code_range_W"],
                         {"lo": 101, "hi": 101, "count": 1})
        self.assertEqual(vb["witness"], "101")
        self.assertEqual(cert["winning_source"], "gamma")
        step = cert["rounding_step"]
        self.assertEqual(step["tick"], "4")
        self.assertEqual(step["rounding"], "half_up")
        self.assertEqual(step["output_value"], "100")
        # 影响决策的取整跳变是上界决胜点 102：100 级 -> 104 级
        provenance_coords = [
            j["coord"]
            for path in cert["boundary_provenance"]
            for j in path["path_in_application_order"]
        ]
        self.assertIn("102", provenance_coords)

    def test_order_changes_conclusion_at_code_101(self):
        # 同一输入码字 101：先 gamma(q=4) 再 beta(q=2) -> 误放行；
        # 先 beta 再 gamma -> beta 的决胜上取把 101 推到 102，
        # gamma 在 102 的半格决胜再上取到 104，链判保密（正确）。
        self.assertTrue(oracle_is_bad(self.policy, ["gamma", "beta"], Fraction(101)))
        self.assertFalse(oracle_is_bad(self.policy, ["beta", "gamma"], Fraction(101)))

        codes_gb = engine_code_set(self.policy, ["gamma", "beta"])
        codes_bg = engine_code_set(self.policy, ["beta", "gamma"])
        self.assertEqual(codes_gb, {101})
        self.assertEqual(codes_bg, set())  # 仅余无码字的 (100,101) 纯细条

        cert_gb = next(c for c in self.certs
                       if c["sequence"]["raw"] == ["gamma", "beta"])
        self.assertEqual(cert_gb["value_bounds"]["code_range_W"]["lo"], 101)
        cert_bg = next(c for c in self.certs
                       if c["sequence"]["raw"] == ["beta", "gamma"])
        self.assertIsNone(cert_bg["value_bounds"]["code_range_W"])
        self.assertEqual(cert_bg["value_bounds"]["real_interval"]["notation"],
                         "(100, 101)")
        self.assertEqual(cert_bg["winning_source"], "beta")

    def test_threshold_closure_at_tie_is_exact(self):
        # T=100 右闭：码字 100 真值放行，不得进入任何误放行区间
        for seq in self.policy.sequences:
            self.assertFalse(engine_bad_at(self.policy, seq, Fraction(100)),
                             msg=f"阈值端点 100 被误判为误放行: {seq}")


class TestExhaustiveCodeAndLatticeEquivalence(unittest.TestCase):
    """独立小穷举：参数网格上把符号枚举与全码/有理点阵扫描逐一对账。"""

    TICKS = ("1", "2", "4", "3/2")
    MODES = ("half_up", "half_even", "half_down", "floor", "ceil")
    OFFSETS = ("0", "1/2", "1", "-1/2")
    SAFE_INTERVALS = [
        RealInterval(Fraction(0), Fraction(16), True, True),    # [0,16] 右闭
        RealInterval(Fraction(0), Fraction(16), True, False),   # [0,16) 右开
        RealInterval(Fraction(8), Fraction(24), False, True),   # (8,24] 左开右闭
        RealInterval(Fraction(8), Fraction(24), True, False),   # [8,24) 左闭右开
    ]

    def _specs(self):
        for width in (4, 5):
            for tick in self.TICKS:
                for mode in self.MODES:
                    for offset in self.OFFSETS:
                        src = SourceSpec(id="s", name="s", tick=tick,
                                         rounding=mode, offset=offset, width=width)
                        for safe in self.SAFE_INTERVALS:
                            # 序列集合：单源、重复两次/三次、以及与第二源同刻/异刻
                            src2 = SourceSpec(id="t", name="t", tick="2",
                                              rounding="half_even", offset="1/2",
                                              width=width)
                            pol = make_policy(
                                width=width,
                                sources={"s": src, "t": src2},
                                safe=safe,
                                sequences=[["s"], ["s", "s"], ["s", "s", "s"],
                                           ["s", "t"], ["t", "s"], ["t", "t"]],
                                override="last",
                                name=f"grid-w{width}-{tick}-{mode}-{offset}")
                            yield pol

    def test_all_specs_code_exhaustive_match(self):
        checked = 0
        for pol in self._specs():
            for seq in pol.sequences:
                oracle_codes = brute_force_codes(pol, seq)
                analysis = analyze_sequence(pol, seq)
                engine_codes: set[int] = set()
                for region in analysis.regions:
                    if region.code_range is not None:
                        lo, hi = region.code_range
                        engine_codes.update(range(lo, hi + 1))
                self.assertEqual(
                    engine_codes, oracle_codes,
                    msg=(f"码字集合不一致 {pol.name} seq={seq}: "
                         f"engine={sorted(engine_codes)} oracle={sorted(oracle_codes)}"),
                )
                # 每个枚举区间都必须能被独立证书复核通过
                for region in analysis.regions:
                    cert = build_certificate(pol, analysis, region)
                    verif = verify_certificate(pol, cert)
                    self.assertTrue(verif["ok"],
                                    msg=f"证书复核失败 {pol.name} {seq}: {verif['errors']}")
                checked += 1
        self.assertGreater(checked, 2000)  # 确为大规模小穷举网格

    def test_rational_lattice_both_directions_match(self):
        """分母 24 点阵（覆盖所有 tick/offset/阈值决胜点）逐点对账。"""
        denom = 24
        for pol in self._specs():
            for seq in pol.sequences[:3]:  # 单源/重复链即可覆盖取整复合
                analysis = analyze_sequence(pol, seq)
                region_intervals = [
                    RealInterval(r.lo, r.hi, r.lo_closed, r.hi_closed)
                    for r in analysis.regions
                ]

                def engine_bad_fast(v: Fraction) -> bool:
                    return any(iv.contains(v) for iv in region_intervals)

                max_k = ((1 << pol.width) - 1) * denom  # 定义域 [0, 2^W-1] 闭
                for k in range(0, max_k + 1):
                    v = Fraction(k, denom)
                    oracle_bad = oracle_is_bad(pol, seq, v)
                    engine_bad = engine_bad_fast(v)
                    self.assertEqual(
                        engine_bad, oracle_bad,
                        msg=f"有理点阵不一致 {pol.name} seq={seq} v={fmt(v)} "
                            f"engine={engine_bad} oracle={oracle_bad}",
                    )


class TestRepeatedSignatures(unittest.TestCase):
    """重复签章：同一带一致性偏移的取整映射多次复合，误放行区间逐次扩大。"""

    def _policy(self, repeats=3):
        src = SourceSpec(id="sig", name="重复签章源", tick="1",
                         rounding="floor", offset="-1/2", width=5)
        return make_policy(
            width=5, sources={"sig": src},
            safe=RealInterval(Fraction(0), Fraction(20), True, True),
            sequences=[["sig"] * n for n in range(1, repeats + 1)],
            name="repeat-offset-floor")

    def test_repeat_changes_conclusion_and_enumeration_matches(self):
        pol = self._policy()
        expected = {1: {21}, 2: {21, 22}, 3: {21, 22, 23}}
        for n, want in expected.items():
            seq = ["sig"] * n
            oracle_codes = brute_force_codes(pol, seq)
            engine_codes = engine_code_set(pol, seq)
            self.assertEqual(oracle_codes, want)
            self.assertEqual(engine_codes, want)
            analysis = analyze_sequence(pol, seq)
            self.assertEqual([s.id for s in analysis.effective], ["sig"] * n)
            # 证书码字界与获胜来源/取整步
            certs = [build_certificate(pol, analysis, r) for r in analysis.regions]
            code_union = set()
            for c in certs:
                self.assertEqual(c["winning_source"], "sig")
                self.assertEqual(c["rounding_step"]["tick"], "1")
                self.assertEqual(c["rounding_step"]["rounding"], "floor")
                self.assertEqual(c["rounding_step"]["offset"], "-1/2")
                cr = c["value_bounds"]["code_range_W"]
                code_union.update(range(cr["lo"], cr["hi"] + 1))
                self.assertTrue(verify_certificate(pol, c)["ok"])
            self.assertEqual(code_union, want)

    def test_repeat_trace_shows_each_application(self):
        pol = self._policy()
        chain = normalize_sequence(["sig", "sig"], pol.sources, "last")
        # 见证码 22：第一次 floor(22-1/2)=21；第二次 floor(21-1/2)=20 -> 放行
        trace = evaluate_trace(chain, Fraction(22))
        self.assertEqual(len(trace), 2)
        self.assertEqual([t.output_value for t in trace],
                         [Fraction(21), Fraction(20)])
        analysis = analyze_sequence(pol, ["sig", "sig"])
        self.assertTrue(any(r.code_range == (21, 22) for r in analysis.regions))


class TestConsistencyOffsetSweep(unittest.TestCase):
    """一致性偏移扫描：偏移移动网格相位，枚举器与穷举始终一致。"""

    OFFSETS = ("-1", "-1/2", "0", "1/4", "1/2", "1", "3/2")

    def test_offset_sweep_equivalence_and_shift(self):
        for off in self.OFFSETS:
            src = SourceSpec(id="beta", name="偏移源", tick="2",
                             rounding="half_up", offset=off, width=6)
            pol = make_policy(
                width=6, sources={"beta": src},
                safe=RealInterval(Fraction(0), Fraction(16), True, True),
                sequences=[["beta"], ["beta", "beta"]],
                name=f"offset-{off}")
            for seq in pol.sequences:
                self.assertEqual(engine_code_set(pol, seq),
                                 brute_force_codes(pol, seq),
                                 msg=f"offset={off} seq={seq}")
            # 断点坐标随偏移精确平移
            analysis = analyze_sequence(pol, ["beta"])
            jump_coords = {r.coord for r in analysis.boundaries
                           if r.kind == "chain_jump"}
            delta = fr(off)
            # 阈值 16 恰为 q=2 网格级；相关跳变坐标 = 15 - δ 与 17 - δ
            self.assertIn(Fraction(15) - delta, jump_coords)
            self.assertIn(Fraction(17) - delta, jump_coords)


class TestSameTickOverride(unittest.TestCase):
    """同刻覆盖：异源共用 q=2 刻度时 last 覆盖；compose 全复合对照。"""

    def _policies(self):
        b1 = SourceSpec(id="b1", name="同刻源甲(half_up)", tick="2",
                        rounding="half_up", offset="0", width=6)
        b2 = SourceSpec(id="b2", name="同刻源乙(half_even)", tick="2",
                        rounding="half_even", offset="0", width=6)
        safe = RealInterval(Fraction(0), Fraction(20), True, True)
        last = make_policy(width=6, sources={"b1": b1, "b2": b2}, safe=safe,
                           sequences=[["b1", "b2"], ["b2", "b1"],
                                      ["b1", "b2", "b1"]],
                           override="last", name="same-tick-last")
        compose = make_policy(width=6, sources={"b1": b1, "b2": b2}, safe=safe,
                              sequences=[["b1", "b2"], ["b2", "b1"]],
                              override="compose", name="same-tick-compose")
        return last, compose

    def test_last_override_selects_later_same_tick_source(self):
        last, _ = self._policies()
        # ["b1","b2"] 同刻 -> 后签 b2 覆盖，有效链仅 [b2]；
        # 码 21 在 half_even 决胜（m=10 偶）下被取到 20 -> 误放行。
        self.assertEqual(normalize_sequence(["b1", "b2"], last.sources, "last"),
                         [last.sources["b2"]])
        self.assertEqual(brute_force_codes(last, ["b1", "b2"]), {21})
        self.assertEqual(engine_code_set(last, ["b1", "b2"]), {21})
        analysis = analyze_sequence(last, ["b1", "b2"])
        certs = [build_certificate(last, analysis, r) for r in analysis.regions]
        self.assertTrue(any(c["winning_source"] == "b2"
                            and c["value_bounds"]["code_range_W"]["lo"] == 21
                            for c in certs))
        for c in certs:
            self.assertTrue(verify_certificate(last, c)["ok"])

        # 反序 ["b2","b1"] -> 赢家 b1（half_up 在 21 决胜上取到 22），无码字级误放
        self.assertEqual(normalize_sequence(["b2", "b1"], last.sources, "last"),
                         [last.sources["b1"]])
        self.assertEqual(brute_force_codes(last, ["b2", "b1"]), set())
        self.assertEqual(engine_code_set(last, ["b2", "b1"]), set())

        # ["b1","b2","b1"]：同刻最后权威是 b1，保留 b1 的两次重复复合
        eff = normalize_sequence(["b1", "b2", "b1"], last.sources, "last")
        self.assertEqual([s.id for s in eff], ["b1", "b1"])

    def test_compose_keeps_both_mappings_and_differs(self):
        _, compose = self._policies()
        # 不覆盖：b1(half_up) 先把 21 上取到 22，b2(half_even) 对 22 精确 -> 22，
        # 链判保密，码 21 不再误放行（同刻覆盖策略与复合策略结论不同）。
        self.assertEqual(len(normalize_sequence(["b1", "b2"], compose.sources,
                                                "compose")), 2)
        self.assertEqual(brute_force_codes(compose, ["b1", "b2"], "compose"), set())
        self.assertEqual(engine_code_set(compose, ["b1", "b2"]), set())
        # 引擎与穷举在反序复合上也一致
        self.assertEqual(engine_code_set(compose, ["b2", "b1"]),
                         brute_force_codes(compose, ["b2", "b1"], "compose"))


class TestWidthSaturation(unittest.TestCase):
    """来源码字位宽小于输入位宽时的顶部饱和：饱和输出把高保密码压到阈值内。"""

    def test_top_saturation_misfire_interval_and_certificate(self):
        # W=6 定义域 0..63；来源 q=4、w=4 -> 网格索引钳制到 0..15，
        # 最大输出 4*15=60。Safe=[0,60] 右闭：链恒放行（输出饱和≤60），
        # 真值保密码 61,62,63 全部误放行，区间 (60,63] -> 码字 [61,63]。
        sat = SourceSpec(id="sat", name="饱和刻度源(q=4,w=4)", tick="4",
                         rounding="half_up", offset="0", width=4)
        pol = make_policy(
            width=6, sources={"sat": sat},
            safe=RealInterval(Fraction(0), Fraction(60), True, True),
            sequences=[["sat"]], name="top-saturation")

        oracle_codes = brute_force_codes(pol, ["sat"])
        self.assertEqual(oracle_codes, {61, 62, 63})
        analysis = analyze_sequence(pol, ["sat"])
        self.assertEqual(engine_code_set(pol, ["sat"]), {61, 62, 63})
        self.assertEqual(len(analysis.regions), 1)
        region = analysis.regions[0]
        self.assertEqual((str(region.lo), region.lo_closed,
                          str(region.hi), region.hi_closed),
                         ("60", False, "63", True))
        self.assertEqual(region.code_range, (61, 63))
        self.assertEqual(region.winner_source, "sat")
        # 区间见证点 61.5 落在 k=15 的名义舍入胞 [58,62) 内（未饱和）；
        # 饱和发生在码 62（上决胜点 raw=16 钳回 15）与 63。
        self.assertFalse(region.trace[-1].clamped)
        chain = normalize_sequence(["sat"], pol.sources, "last")
        for code in (62, 63):
            step = evaluate_trace(chain, Fraction(code))[-1]
            self.assertTrue(step.clamped, msg=f"码 {code} 应触发顶部饱和")
            self.assertEqual((step.raw_index, step.grid_index,
                              step.output_value), (16, 15, Fraction(60)))

        cert = build_certificate(pol, analysis, region)
        self.assertTrue(verify_certificate(pol, cert)["ok"])
        step_cert = cert["rounding_step"]
        self.assertEqual(step_cert["mapped_value"], "60")
        self.assertEqual(step_cert["grid_index"], 15)
        self.assertEqual(step_cert["k_max"], 15)
        self.assertFalse(step_cert["clamped"])  # 见证点步骤本身未钳制
        self.assertEqual((step_cert["cell_lo"], step_cert["cell_hi"],
                          step_cert["cell_lo_inclusive"],
                          step_cert["cell_hi_inclusive"]),
                         ("58", "62", True, False))
        self.assertEqual(cert["value_bounds"]["code_range_W"],
                         {"lo": 61, "hi": 63, "count": 3})

    def test_saturation_equivalence_across_modes(self):
        for mode in ("half_up", "half_even", "half_down", "floor", "ceil"):
            sat = SourceSpec(id="sat", name="sat", tick="4", rounding=mode,
                             offset="0", width=4)
            pol = make_policy(
                width=6, sources={"sat": sat},
                safe=RealInterval(Fraction(0), Fraction(56), True, True),
                sequences=[["sat"]], name=f"sat-{mode}")
            self.assertEqual(engine_code_set(pol, ["sat"]),
                             brute_force_codes(pol, ["sat"]),
                             msg=f"饱和模式 {mode} 枚举与穷举不一致")
            analysis = analyze_sequence(pol, ["sat"])
            for region in analysis.regions:
                cert = build_certificate(pol, analysis, region)
                verif = verify_certificate(pol, cert)
                self.assertTrue(verif["ok"],
                                msg=f"饱和证书复核失败 {mode}: {verif['errors']}")


class TestCertificateTamper(unittest.TestCase):
    def test_tampered_certificate_fails_verification(self):
        policy = load_policy(SPEC_PATH)
        _enum, certs = build_all_certificates(policy)
        # 选 gamma 单源证书（获胜来源明确为 gamma），篡改获胜来源
        gamma_cert = next(c for c in certs if c["sequence"]["raw"] == ["gamma"])
        cert = json.loads(json.dumps(gamma_cert))
        self.assertTrue(verify_certificate(policy, cert)["ok"])
        cert["winning_source"] = "alpha"  # 篡改获胜来源
        result = verify_certificate(policy, cert)
        self.assertFalse(result["ok"])
        self.assertFalse(result["checks"]["winner_matches_attribution"])

        cert2 = json.loads(json.dumps(gamma_cert))
        cert2["value_bounds"]["witness"] = "1"  # 篡改见证点（远离区间）
        self.assertFalse(verify_certificate(policy, cert2)["ok"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
