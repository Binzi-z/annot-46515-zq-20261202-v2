"""证书构造与独立复核。

每张证书对应“某条签章序列下一个极大的、仍可能误放行的精确输入区间”，
必须写出题面要求的三项核心内容：

- ``winning_source``     : 获胜来源（前缀判定首次被该步取整翻转的签章源）
- ``rounding_step``      : 影响实际决策的取整步（刻度、模式、偏移、索引、
                           该输出级的精确取值界与决胜坐标）
- ``value_bounds``       : 误放行区间的精确有理取值界（含闭开性）以及
                           W 位码字区间 ``code_range``

``verify_certificate`` 不信任证书自报结论，而是用引擎与独立 oracle
两套路径重新核验见证点、区间归属、获胜步骤与枚举完备性。
"""

from __future__ import annotations

import hashlib
import json
from fractions import Fraction
from pathlib import Path
from typing import Optional

from .engine import BadRegion, PolicyEnumeration, SequenceAnalysis, enumerate_policy
from .exact import RealInterval, fmt, fr
from .model import Policy


def _cert_id(policy: Policy, analysis: SequenceAnalysis, region: BadRegion) -> str:
    raw = "|".join([
        policy.name, policy.revision, analysis.seqkey,
        fmt(region.lo), str(region.lo_closed),
        fmt(region.hi), str(region.hi_closed),
        region.winner_source or "",
    ])
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"CERT-{digest}"


def build_certificate(policy: Policy, analysis: SequenceAnalysis,
                      region: BadRegion) -> dict:
    cert = {
        "certificate_id": _cert_id(policy, analysis, region),
        "kind": "synthetic-offline-release-misfire-interval",
        "policy": {
            "name": policy.name,
            "revision": policy.revision,
            "width_bits": policy.width,
            "domain": policy.domain.to_data(),
            "safe_real_interval": policy.safe_interval.to_data(),
            "same_tick_override": policy.same_tick_override,
        },
        "sequence": {
            "raw": region.raw_sequence,
            "effective": region.effective_ids,
            "order_matters": len(region.raw_sequence) > 1
            or len(region.effective_ids) != len(set(region.effective_ids)),
        },
        "finding": {
            "verdict_truth": "SECRET",
            "verdict_implemented": "RELEASE",
            "meaning": "该区间内的真实强度按阈值区间应保密，顺序签章映射后的"
                       "实现路径却判为放行（误放行/fail-open）。",
        },
        "value_bounds": {
            "real_interval": {
                "lo": fmt(region.lo),
                "lo_inclusive": region.lo_closed,
                "hi": fmt(region.hi),
                "hi_inclusive": region.hi_closed,
                "notation": _notation(region.lo, region.hi,
                                      region.lo_closed, region.hi_closed),
            },
            "witness": fmt(region.witness),
            "witness_is_point": region.lo == region.hi,
            "code_range_W": (
                {"lo": region.code_range[0], "hi": region.code_range[1],
                 "count": region.code_range[1] - region.code_range[0] + 1}
                if region.code_range is not None else None
            ),
            "admissible_word": region.code_range is not None,
        },
        "winning_source": region.winner_source,
        "rounding_step": region.decisive_step,
        "signature_trace": [step.to_data() for step in region.trace],
        "boundary_provenance": [
            {
                "path_in_application_order": [jump.to_data() for jump in path],
            }
            for path in region.critical_paths
        ],
        "atomic_cells": [
            {
                "kind": c.kind,
                "lo": fmt(c.lo),
                "hi": fmt(c.hi),
                "sample": fmt(c.sample),
                "truth_release": c.truth_release,
                "chain_release": c.chain_release,
                "bad": c.bad,
            }
            for c in region.cells
        ],
    }
    return cert


def _notation(lo: Fraction, hi: Fraction, lo_inc: bool, hi_inc: bool) -> str:
    left = "[" if lo_inc else "("
    right = "]" if hi_inc else ")"
    return f"{left}{fmt(lo)}, {fmt(hi)}{right}"


def build_all_certificates(policy: Policy) -> tuple[PolicyEnumeration, list[dict]]:
    enumeration = enumerate_policy(policy)
    certs: list[dict] = []
    for analysis in enumeration.analyses:
        for region in analysis.regions:
            certs.append(build_certificate(policy, analysis, region))
    return enumeration, certs


# ---------------------------------------------------------------------------
# 复核
# ---------------------------------------------------------------------------

def verify_certificate(policy: Policy, cert: dict) -> dict:
    """对单张证书做独立复核，返回逐项检查结果。"""
    checks: dict[str, bool] = {}
    errors: list[str] = []

    def record(name: str, ok: bool, detail: str = "") -> None:
        checks[name] = bool(ok)
        if not ok:
            errors.append(f"{name}: {detail}")

    vb = cert.get("value_bounds", {})
    ri = vb.get("real_interval", {})
    try:
        lo = fr(ri["lo"])
        hi = fr(ri["hi"])
        lo_inc = bool(ri["lo_inclusive"])
        hi_inc = bool(ri["hi_inclusive"])
        witness = fr(vb["witness"])
    except (KeyError, ValueError, TypeError) as exc:
        return {"certificate_id": cert.get("certificate_id"), "ok": False,
                "checks": {}, "errors": [f"取值界无法解析: {exc}"]}

    record("bounds_ordered", lo <= hi, f"lo={fmt(lo)} hi={fmt(hi)}")
    interval = RealInterval(lo, hi, lo_inc, hi_inc)
    record("witness_inside_bounds", interval.contains(witness),
           f"witness={fmt(witness)} 不在 {ri.get('notation')}")
    record("witness_in_domain",
           policy.domain.contains(witness),
           f"witness={fmt(witness)} 超出定义域 {policy.domain.notation()}")

    seq = cert.get("sequence", {}).get("raw", [])
    # 用引擎路径在见证点重算
    from .engine import analyze_sequence
    analysis = analyze_sequence(policy, seq)
    engine_region = next(
        (r for r in analysis.regions
         if r.lo == lo and r.hi == hi
         and r.lo_closed == lo_inc and r.hi_closed == hi_inc),
        None,
    )
    record("region_in_enumeration", engine_region is not None,
           "证书区间不在引擎枚举结果中（可能被篡改或策略已变）")

    # 用独立 oracle 在见证点重算
    from .oracle import oracle_is_bad
    try:
        oracle_bad = oracle_is_bad(policy, seq, witness)
        record("oracle_witness_is_misfire", oracle_bad,
               f"独立穷举预言机在见证点 {fmt(witness)} 未发现误放行")
    except Exception as exc:  # 复核本身不应崩
        record("oracle_witness_is_misfire", False, repr(exc))

    # 用引擎直接重算见证点两侧/端点，确认区间闭开性与结论一致
    from .engine import chain_release
    chain = analysis.effective
    truth_at_w = policy.safe_interval.contains(witness)
    impl_at_w = chain_release(chain, policy.safe_interval, witness)
    record("witness_truth_secret", truth_at_w is False,
           f"真值在见证点判定为放行而非保密")
    record("witness_chain_release", impl_at_w is True,
           f"实现链在见证点未放行")

    # 获胜来源与取整步必须与重算的前缀翻转一致
    winner = cert.get("winning_source")
    step = cert.get("rounding_step") or {}
    record("winner_known_source", winner in policy.sources,
           f"获胜来源 {winner!r} 不在策略来源表中")
    record("winner_matches_attribution",
           engine_region is not None and engine_region.winner_source == winner,
           f"证书获胜来源 {winner} 与重算归因 {engine_region.winner_source if engine_region else None} 不一致")
    if step:
        src = policy.sources.get(step.get("source"))
        record("rounding_step_tick_matches_source",
               src is not None and fr(step.get("tick")) == src.tick
               and step.get("rounding") == src.rounding
               and fr(step.get("offset")) == src.offset,
               "证书取整步的刻度/模式/偏移与来源定义不符")
        record("rounding_step_output_matches",
               step.get("output_value") == step.get("mapped_value"),
               "取整步输出与映射级不一致")

    # 码字区间必须与真实界换算一致，且其中每个码字都被 oracle 判为误放行
    cr = vb.get("code_range_W")
    if cr is not None:
        clo, chi = int(cr["lo"]), int(cr["hi"])
        from .engine import region_code_range
        expected = region_code_range(lo, hi, lo_inc, hi_inc, policy.width)
        record("code_range_matches_bounds", expected == (clo, chi),
               f"证书码字区间 [{clo},{chi}] 与精确换算 {expected} 不符")
        if expected is not None:
            # 复核不展开整个码字区间（大位宽下可能天文数字）：
            # 区间完备性由 region_in_enumeration 的符号枚举背书，
            # 这里对码字区间的下界、上界、中点三个精确码字做独立 oracle 抽验。
            probe_codes = sorted({clo, chi, (clo + chi) // 2})
            probe_ok = all(
                oracle_is_bad(policy, seq, Fraction(x)) for x in probe_codes
            )
            record("code_range_probes_are_bad", probe_ok,
                   f"码字区间端点/中点抽验 {probe_codes} 未全部误放行")
    else:
        from .engine import region_code_range
        expected = region_code_range(lo, hi, lo_inc, hi_inc, policy.width)
        record("empty_code_range_correct", expected is None,
               f"证书声称无 W 位码字，但换算得到 {expected}")

    ok = all(checks.values())
    return {
        "certificate_id": cert.get("certificate_id"),
        "ok": ok,
        "checks": checks,
        "errors": errors,
    }


def write_certificates(policy: Policy, out_dir: str | Path
                       ) -> tuple[list[dict], list[dict], dict]:
    """生成全部证书、逐张复核并落盘，返回 ``(certs, verifications, report)``。"""
    out = Path(out_dir)
    cert_dir = out / "certificates"
    cert_dir.mkdir(parents=True, exist_ok=True)

    enumeration, certs = build_all_certificates(policy)
    verifications = [verify_certificate(policy, c) for c in certs]

    for cert in certs:
        cid = cert["certificate_id"]
        (cert_dir / f"{cid}.json").write_text(
            json.dumps(cert, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
    (out / "certificates.jsonl").write_text(
        "\n".join(json.dumps(c, ensure_ascii=False) for c in certs) + "\n",
        encoding="utf-8",
    )
    (out / "verification.json").write_text(
        json.dumps(verifications, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )

    per_sequence = []
    for analysis in enumeration.analyses:
        per_sequence.append({
            "sequence": analysis.raw_sequence,
            "seqkey": analysis.seqkey,
            "effective_sequence": [s.id for s in analysis.effective],
            "breakpoint_count": len(analysis.coords),
            "boundary_record_count": len(analysis.boundaries),
            "bad_region_count": len(analysis.regions),
            "code_level_certificate_count": sum(
                1 for r in analysis.regions if r.code_range is not None),
            "real_sliver_certificate_count": sum(
                1 for r in analysis.regions if r.code_range is None),
        })

    report = {
        "tool": "release_checker",
        "policy": policy.to_data(),
        "summary": {
            "sequences_reviewed": len(policy.sequences),
            "certificates": len(certs),
            "certificates_verified_ok": sum(1 for v in verifications if v["ok"]),
            "certificates_verified_failed": sum(1 for v in verifications if not v["ok"]),
            "code_level_certificates": sum(
                1 for c in certs if c["value_bounds"]["admissible_word"]),
            "real_sliver_certificates": sum(
                1 for c in certs if not c["value_bounds"]["admissible_word"]),
            "total_boundary_records": len(enumeration.boundary_records()),
        },
        "per_sequence": per_sequence,
        "verifications": verifications,
    }
    (out / "report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    return certs, verifications, report
