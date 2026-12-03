"""规模测试：对“一条范围修订”测量实际变化的边界数。

场景是一个大位宽合成策略（默认 W=128，码字空间 2^128），三个签章
来源分别使用 ``1``、``2^6=64``、``2^12=4096`` 三种定点刻度。修订只
改动安全发布区间的**一条上界**：

    v1: Safe = [0, 100000]  （右端闭）
    v2: Safe = [0, 104096]  （右端闭，恰为 gamma 一个刻度 4096）

检查器的边界台账由稳定身份 ``(序列, 边界 bid)`` 标识。修订前后按身份
diff：坐标移动记 ``moved``，新出现记 ``added``，消失记 ``removed``；
``changed_count`` 即“这条范围修订实际变化的边界数”。该计数只依赖
局部边界几何，与 W 无关——这正是不逐点扫描的规模性质。
"""

from __future__ import annotations

import dataclasses
import time
from fractions import Fraction
from typing import Optional

from .certify import build_all_certificates, verify_certificate
from .engine import BoundaryRecord, enumerate_policy
from .exact import RealInterval, fmt, fr
from .model import Policy, SourceSpec


SCALE_SEQUENCES = [
    ["alpha"],
    ["beta"],
    ["gamma"],
    ["gamma", "beta"],
    ["beta", "gamma"],
    ["gamma", "gamma"],
    ["alpha", "gamma", "beta"],
]

HI_V1 = "100000"
HI_V2 = "104096"  # = 100000 + 4096（gamma 的一个刻度）


def build_scale_policy(width: int = 128, hi: str = HI_V1,
                       revision: str = "v1",
                       sequences: Optional[list[list[str]]] = None) -> Policy:
    """构造大位宽规模策略。阈值坐标固定，故 W 只需足够覆盖阈值。"""
    domain_hi = Fraction((1 << width) - 1)
    hi_f = fr(hi)
    if hi_f > domain_hi:
        raise ValueError(
            f"阈值上界 {hi} 超出 W={width} 定义域上界 {fmt(domain_hi)}；"
            f"规模扫描请使用 W>=17"
        )
    sources = {
        "alpha": SourceSpec(
            id="alpha", name="甲源·刻度1", tick="1",
            rounding="half_up", offset="0", width=width,
        ),
        "beta": SourceSpec(
            id="beta", name="乙源·刻度64", tick="64",
            rounding="half_up", offset="0", width=width,
        ),
        "gamma": SourceSpec(
            id="gamma", name="丙源·刻度4096", tick="4096",
            rounding="half_up", offset="0", width=width,
        ),
    }
    return Policy(
        name="合成离线发布策略·规模修订场景",
        width=width,
        domain=RealInterval(Fraction(0), domain_hi, True, True),
        safe_interval=RealInterval(Fraction(0), hi_f, True, True),
        sources=sources,
        sequences=[list(s) for s in (sequences or SCALE_SEQUENCES)],
        same_tick_override="last",
        revision=revision,
        case="一条范围修订的边界变化测量",
    )


def revise_safe_hi(policy: Policy, new_hi: str,
                   new_revision: str = "v2") -> Policy:
    """只修订安全区间的上界（一条范围修订），其余数据保持不变。"""
    new_safe = RealInterval(
        lo=policy.safe_interval.lo,
        hi=fr(new_hi),
        lo_inclusive=policy.safe_interval.lo_inclusive,
        hi_inclusive=policy.safe_interval.hi_inclusive,
    )
    return dataclasses.replace(
        policy, safe_interval=new_safe, revision=new_revision
    )


def _record_key(rec: BoundaryRecord) -> tuple[str, str]:
    return (rec.seqkey, rec.bid)


def diff_boundaries(old: list[BoundaryRecord], new: list[BoundaryRecord]) -> dict:
    """按稳定身份对两份边界台账做结构 diff。"""
    old_map = {_record_key(r): r for r in old}
    new_map = {_record_key(r): r for r in new}

    added, removed, moved, unchanged = [], [], [], []
    for key, rec in new_map.items():
        if key not in old_map:
            added.append(_rec_row(rec))
        elif old_map[key].coord != rec.coord:
            moved.append({
                "seqkey": key[0],
                "bid": key[1],
                "kind": rec.kind,
                "from": fmt(old_map[key].coord),
                "to": fmt(rec.coord),
            })
        else:
            unchanged.append(key)
    for key, rec in old_map.items():
        if key not in new_map:
            removed.append(_rec_row(rec))

    return {
        "added": added,
        "removed": removed,
        "moved": moved,
        "added_count": len(added),
        "removed_count": len(removed),
        "moved_count": len(moved),
        "changed_count": len(added) + len(removed) + len(moved),
        "unchanged_count": len(unchanged),
        "old_total": len(old_map),
        "new_total": len(new_map),
    }


def _rec_row(rec: BoundaryRecord) -> dict:
    return {
        "seqkey": rec.seqkey,
        "bid": rec.bid,
        "kind": rec.kind,
        "coord": fmt(rec.coord),
        "source": rec.source_id,
        "stage": rec.stage,
        "k": rec.k,
    }


def _per_sequence_diff(old_enum, new_enum) -> list[dict]:
    old_by_seq = {a.seqkey: a.boundaries for a in old_enum.analyses}
    new_by_seq = {a.seqkey: a.boundaries for a in new_enum.analyses}
    rows = []
    for key in new_by_seq:
        d = diff_boundaries(old_by_seq.get(key, []), new_by_seq[key])
        rows.append({
            "sequence": key,
            "old_boundaries": d["old_total"],
            "new_boundaries": d["new_total"],
            "added": d["added_count"],
            "removed": d["removed_count"],
            "moved": d["moved_count"],
            "changed_count": d["changed_count"],
            "moved_detail": d["moved"],
            "added_detail": d["added"],
            "removed_detail": d["removed"],
        })
    return rows


def measure_revision(width: int = 128,
                    hi_old: str = HI_V1, hi_new: str = HI_V2) -> dict:
    """运行 v1/v2 全序列枚举并测量修订实际变化的边界数。"""
    p1 = build_scale_policy(width=width, hi=hi_old, revision="v1")
    p2 = revise_safe_hi(p1, hi_new, "v2")

    t0 = time.perf_counter()
    enum1 = enumerate_policy(p1)
    t_enum1 = time.perf_counter() - t0

    t0 = time.perf_counter()
    enum2 = enumerate_policy(p2)
    t_enum2 = time.perf_counter() - t0

    # 证书生成+复核路径也计时一次（含逐张独立复核）
    t0 = time.perf_counter()
    _enum1c, certs1 = build_all_certificates(p1)
    verifs1 = [verify_certificate(p1, c) for c in certs1]
    t_cert1 = time.perf_counter() - t0
    t0 = time.perf_counter()
    _enum2c, certs2 = build_all_certificates(p2)
    verifs2 = [verify_certificate(p2, c) for c in certs2]
    t_cert2 = time.perf_counter() - t0

    diff = diff_boundaries(enum1.boundary_records(), enum2.boundary_records())
    per_seq = _per_sequence_diff(enum1, enum2)

    def region_summary(enum, certs, verifs):
        return {
            "bad_regions": sum(len(a.regions) for a in enum.analyses),
            "certificates": len(certs),
            "certificates_verified_ok": sum(1 for v in verifs if v["ok"]),
            "code_level_certificates": sum(
                1 for c in certs if c["value_bounds"]["admissible_word"]),
            "real_sliver_certificates": sum(
                1 for c in certs if not c["value_bounds"]["admissible_word"]),
        }

    return {
        "width": width,
        "code_space_size": f"2^{width}",
        "revision": {
            "field": "safe_interval.hi",
            "old": hi_old,
            "new": hi_new,
            "closure": "right-closed ([0,hi])",
            "delta": fmt(fr(hi_new) - fr(hi_old)),
        },
        "sequences_reviewed": [s for s in SCALE_SEQUENCES],
        "boundary_diff": diff,
        "changed_boundary_count": diff["changed_count"],
        "per_sequence": per_seq,
        "v1": region_summary(enum1, certs1, verifs1),
        "v2": region_summary(enum2, certs2, verifs2),
        "timing_seconds": {
            "enumerate_v1": round(t_enum1, 6),
            "enumerate_v2": round(t_enum2, 6),
            "certify_and_verify_v1": round(t_cert1, 6),
            "certify_and_verify_v2": round(t_cert2, 6),
        },
    }


def width_sweep(widths=(17, 20, 24, 32, 64, 128, 256)) -> list[dict]:
    """同一修订在不同位宽下的边界变化数与耗时（证明与位宽无关）。"""
    rows = []
    for w in widths:
        m = measure_revision(width=w)
        rows.append({
            "width": w,
            "code_space_size": m["code_space_size"],
            "changed_boundary_count": m["changed_boundary_count"],
            "old_boundary_total": m["boundary_diff"]["old_total"],
            "new_boundary_total": m["boundary_diff"]["new_total"],
            "enumerate_seconds": round(
                m["timing_seconds"]["enumerate_v1"]
                + m["timing_seconds"]["enumerate_v2"], 6),
        })
    return rows


def naive_integer_code_scan(policy: Policy) -> dict:
    """O(2**W) 朴素逐码扫描对照（仅供小位宽基准/测试交叉验证）。

    限定规模场景形状：有效链各步刻度为整数、偏移为 0、模式为
    half_up/floor/ceil，且安全区间为 ``[0, H]`` 右端闭、H 为整数。
    用纯整数运算直接跑顺序链，不经过断点引擎。
    """
    from .model import normalize_sequence

    hi = policy.safe_interval.hi
    if hi is None or hi.denominator != 1:
        raise ValueError("朴素整数扫描要求安全上界为整数")
    if policy.safe_interval.lo not in (None, Fraction(0)):
        raise ValueError("朴素整数扫描仅支持下界 0（或无界）")
    if not policy.safe_interval.hi_inclusive:
        raise ValueError("朴素整数扫描仅支持右端闭区间")
    h = int(hi)

    t_start = time.perf_counter()
    per_sequence: dict[str, int] = {}
    for raw in policy.sequences:
        chain = normalize_sequence(raw, policy.sources, policy.same_tick_override)
        ticks = [int(s.tick) for s in chain]
        modes = [s.rounding for s in chain]
        if any(s.tick.denominator != 1 or s.offset != 0 for s in chain):
            raise ValueError("朴素整数扫描要求整数刻度且零偏移")
        bad = 0
        for x in range(1 << policy.width):
            y = x
            for q, mode in zip(ticks, modes):
                if mode == "half_up":
                    y = ((y + q // 2) // q) * q
                elif mode == "floor":
                    y = (y // q) * q
                elif mode == "ceil":
                    y = ((y + q - 1) // q) * q
                else:
                    raise ValueError(f"朴素整数扫描不支持模式 {mode}")
            if x > h and y <= h:  # 真值保密侧 x>H；实现右端闭放行 y<=H
                bad += 1
        from .engine import seq_key
        per_sequence[seq_key(raw)] = bad
    return {
        "method": "naive_full_code_scan",
        "width": policy.width,
        "code_space_size": f"2^{policy.width}",
        "codes_scanned": 1 << policy.width,
        "sequences": per_sequence,
        "seconds": round(time.perf_counter() - t_start, 4),
    }
