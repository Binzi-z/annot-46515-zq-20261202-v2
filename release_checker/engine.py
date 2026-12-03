"""精确区间枚举引擎（不逐点扫描输入空间）。

核心思路
--------
发布结论是“顺序复合的分段常值量化映射 + 真实区间阈值”的布尔判定。
所有映射与阈值都在精确有理数上。枚举器不显式遍历 ``2**W`` 个码字，而是：

1. 把阈值区间的有限端点作为最终判定目标；
2. 沿签章链**反向传播**：对每个目标值，求每个量化器上“相邻输出级
   恰好夹住目标”的至多两个跳变坐标（由刻度网格的整除关系精确解出），
   这些跳变坐标再作为上一级映射的目标，递归到原始输入空间；
3. 加上定义域端点与真值阈值端点，得到一个与位宽无关、数量为
   ``O(链长 × 阈值端点数)`` 的有理断点集；
4. 用断点把定义域切成“单点胞 + 开区间胞”，每个胞内判定恒定，
   只在每个胞的一个精确代表点上求值，最后把相邻的误放行胞归并为
   带准确闭开性的最大区间并生成证书要素。

小位宽下的全码穷举对照见 ``oracle.py`` 与 ``tests/``。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from fractions import Fraction
from typing import Optional

from .exact import RealInterval, ceil_frac, floor_frac, fmt, quantize_index
from .model import Policy, SourceSpec, normalize_sequence


# ---------------------------------------------------------------------------
# 单步映射与轨迹
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TraceStep:
    """签章链中一个步骤在某个见证点上的精确求值记录。"""

    stage: int
    source_id: str
    source_name: str
    input_value: Fraction
    offset: Fraction
    tick: Fraction
    rounding: str
    grid_index: int          # 钳制后的网格索引 k
    raw_index: int          # 钳制前索引
    clamped: bool
    output_value: Fraction

    def to_data(self) -> dict:
        return {
            "stage": self.stage,
            "source": self.source_id,
            "source_name": self.source_name,
            "input": fmt(self.input_value),
            "offset": fmt(self.offset),
            "tick": fmt(self.tick),
            "rounding": self.rounding,
            "grid_index": self.grid_index,
            "raw_index": self.raw_index,
            "clamped": self.clamped,
            "output": fmt(self.output_value),
        }


def map_one(source: SourceSpec, value: Fraction) -> tuple[Fraction, int, int, bool]:
    """应用一个来源的刻度映射，返回 ``(输出值, 钳制后索引, 原始索引, 是否饱和)``。"""
    z = value + source.offset
    raw_k = quantize_index(z, source.tick, source.rounding)
    k_max = source.k_max
    if k_max is not None:
        clamped_k = min(max(raw_k, 0), k_max)
        clamped = clamped_k != raw_k
    else:
        clamped_k = raw_k
        clamped = False
    return source.tick * clamped_k, clamped_k, raw_k, clamped


def evaluate_trace(chain: list[SourceSpec], value: Fraction) -> list[TraceStep]:
    """在精确点 ``value`` 上顺序执行整条有效签章链。"""
    steps: list[TraceStep] = []
    current = value
    for stage, src in enumerate(chain):
        output, k, raw_k, clamped = map_one(src, current)
        steps.append(TraceStep(
            stage=stage,
            source_id=src.id,
            source_name=src.name,
            input_value=current,
            offset=src.offset,
            tick=src.tick,
            rounding=src.rounding,
            grid_index=k,
            raw_index=raw_k,
            clamped=clamped,
            output_value=output,
        ))
        current = output
    return steps


def chain_release(chain: list[SourceSpec], safe: RealInterval, value: Fraction) -> bool:
    """实现路径（顺序映射后）的放行判定。"""
    steps = evaluate_trace(chain, value)
    final = value if not steps else steps[-1].output_value
    return safe.contains(final)


def quantization_cell(source: SourceSpec, k: int) -> dict:
    """给出量化索引 ``k`` 对应输出级 ``tick*k`` 的**名义精确取值界**。

    边界闭开性按取整决胜规则与偏移精确给出。注意位宽饱和是另一层
    行为：当 ``k == k_max`` 且步骤的 ``clamped=True`` 时，见证点可能
    位于上决胜界之外的饱和平台（``raw_index > k_max`` 被钳回），
    该事实由轨迹的 ``clamped/raw_index`` 与区间分区共同表达；饱和
    入口处输出不再跳变，因此不是决策断点。
    """
    q = source.tick
    d = source.offset
    mode = source.rounding
    k_max = source.k_max

    if mode in ("half_up", "half_down", "half_even"):
        lo = q * (k - Fraction(1, 2)) - d     # 分隔 k-1 与 k 的决胜点
        hi = q * (k + Fraction(1, 2)) - d     # 分隔 k 与 k+1 的决胜点
        # 下界决胜点归属：half_up 与 half_even 偶数 k 时归本级 k
        lo_inc = mode == "half_up" or (mode == "half_even" and k % 2 == 0)
        # 上界决胜点归属：half_down 与 half_even 偶数 k 时归本级 k
        hi_inc = mode == "half_down" or (mode == "half_even" and k % 2 == 0)
    elif mode == "floor":
        # floor 本级 k 的区间为 [qk-d, q(k+1)-d)
        lo = q * k - d
        hi = q * (k + 1) - d
        lo_inc, hi_inc = True, False
    else:  # ceil：本级 k 的区间为 ((k-1)q - d, kq - d]
        lo = q * (k - 1) - d
        hi = q * k - d
        lo_inc, hi_inc = False, True

    return {
        "tick": fmt(q),
        "rounding": mode,
        "offset": fmt(d),
        "grid_index": k,
        "k_max": k_max,
        "mapped_value": fmt(q * k),
        "cell_lo": fmt(lo),
        "cell_hi": fmt(hi),
        "cell_lo_inclusive": lo_inc,
        "cell_hi_inclusive": hi_inc,
        "lower_tie_coordinate": fmt(lo),
        "upper_tie_coordinate": fmt(hi),
        "tie_or_grid_coordinate": fmt(lo),
    }


# ---------------------------------------------------------------------------
# 反向断点传播
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Jump:
    """某个量化器上、分隔相邻两个输出级的一个跳变坐标。"""

    bid: str
    coord: Fraction          # 该跳变在本阶段映射输入空间中的坐标
    stage: int
    source_id: str
    tick: Fraction
    mode: str
    offset: Fraction
    k: int                    # 分隔 q*(k-1) 与 q*k
    level_before: Fraction
    level_after: Fraction
    point_owner: str          # "before" | "after"

    def to_data(self) -> dict:
        return {
            "bid": self.bid,
            "coord": fmt(self.coord),
            "stage": self.stage,
            "source": self.source_id,
            "tick": fmt(self.tick),
            "rounding": self.mode,
            "offset": fmt(self.offset),
            "grid_boundary_k": self.k,
            "level_before": fmt(self.level_before),
            "level_after": fmt(self.level_after),
            "point_owner": self.point_owner,
        }


@dataclass(frozen=True)
class CriticalCoord:
    """原始输入空间中的一个关键断点及其完整传播路径。"""

    coord: Fraction
    path: tuple[Jump, ...]   # 按签章应用顺序（第一跳 -> 最后一跳）


def jump_records_for_target(
    source: SourceSpec,
    target: Fraction,
    stage: int,
    seqkey: str,
) -> list[Jump]:
    """求 ``source`` 映射上可能使输出相对 ``target`` 的判定发生翻转的跳变。

    条件：相邻输出级 ``q*(k-1)``、``q*k`` 夹住 ``target``
    （含相等——阈值恰落在网格级时两侧跳变都重要，闭开性由胞级
    精确求值处理）。由 ``k ∈ [target/q, target/q + 1]`` 精确解出
    至多两个候选索引，与位宽无关、不枚举网格。
    """
    q = source.tick
    ratio = target / q
    k_lo = ceil_frac(ratio)          # k >= ratio
    k_hi = floor_frac(ratio + 1)     # k <= ratio + 1
    k_max = source.k_max
    jumps: list[Jump] = []
    for k in range(k_lo, k_hi + 1):
        if k < 1:
            continue
        if k_max is not None and k > k_max:
            continue
        level_before = q * (k - 1)
        level_after = q * k
        # 精确夹住校验（含端点）
        if not (level_before <= target <= level_after):
            continue
        if source.rounding in ("half_up", "half_down", "half_even"):
            coord = q * (k - Fraction(1, 2)) - source.offset
            if source.rounding == "half_up":
                owner = "after"
            elif source.rounding == "half_down":
                owner = "before"
            else:
                owner = "after" if (k % 2 == 0) else "before"
        elif source.rounding == "floor":
            coord = q * k - source.offset
            owner = "after"
        else:  # ceil
            coord = q * (k - 1) - source.offset
            owner = "before"
        jumps.append(Jump(
            bid=f"{seqkey}:stage{stage}:{source.id}:J{k}",
            coord=coord,
            stage=stage,
            source_id=source.id,
            tick=q,
            mode=source.rounding,
            offset=source.offset,
            k=k,
            level_before=level_before,
            level_after=level_after,
            point_owner=owner,
        ))
    return jumps


def propagate_critical(
    chain: list[SourceSpec],
    targets: list[Fraction],
    seqkey: str,
) -> list[CriticalCoord]:
    """把阈值目标沿链反向传播为原始输入空间的关键断点。"""
    # 工作项：(当前阶段输入空间中的目标值, 已发现的下游跳变路径[应用顺序])
    items: list[tuple[Fraction, list[Jump]]] = [(t, []) for t in targets]
    for stage in range(len(chain) - 1, -1, -1):
        src = chain[stage]
        next_items: list[tuple[Fraction, list[Jump]]] = []
        for target, downstream in items:
            for jump in jump_records_for_target(src, target, stage, seqkey):
                # 本阶段跳变在应用顺序上位于所有下游跳变之前
                next_items.append((jump.coord, [jump] + downstream))
        items = next_items
    # 同一原始坐标可能经多条路径到达，按坐标归并保留全部路径
    merged: dict[Fraction, list[tuple[Jump, ...]]] = {}
    for coord, path in items:
        merged.setdefault(coord, []).append(tuple(path))
    return [
        CriticalCoord(coord=c, path=tuple(paths[0]))
        if len(paths) == 1 else CriticalCoord(coord=c, path=tuple(sorted(paths, key=lambda p: [j.bid for j in p])[0]))
        for c, paths in merged.items()
    ]


# ---------------------------------------------------------------------------
# 胞分区与误放行区间
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Cell:
    kind: str               # "point" | "open"
    lo: Fraction
    hi: Fraction
    sample: Fraction
    truth_release: bool
    chain_release: bool
    bad: bool


@dataclass
class BadRegion:
    """一个极大的“实现放行、真值保密”连通区间（证书的核心对象）。"""

    seqkey: str
    raw_sequence: list[str]
    effective_ids: list[str]
    lo: Fraction
    hi: Fraction
    lo_closed: bool
    hi_closed: bool
    witness: Fraction
    cells: list[Cell] = field(default_factory=list)
    trace: list[TraceStep] = field(default_factory=list)
    winner_source: Optional[str] = None
    decisive_step: Optional[dict] = None
    code_range: Optional[tuple[int, int]] = None
    critical_paths: list[tuple[Jump, ...]] = field(default_factory=list)

    @property
    def is_code_level(self) -> bool:
        return self.code_range is not None


def region_code_range(region_lo: Fraction, region_hi: Fraction,
                      lo_closed: bool, hi_closed: bool, width: int
                      ) -> Optional[tuple[int, int]]:
    """把真实区间映射到 W 位无符号整数码字的闭区间 ``[code_lo, code_hi]``。

    输入码字 ``x`` 表示原始强度单位 ``v = x``（W 位码，``0..2^W-1``）。
    闭开性按端点精确换算；区间内若无整数码字则返回 None（纯边界细条）。
    """
    code_min = 0
    code_max = (1 << width) - 1
    if lo_closed:
        c_lo = ceil_frac(region_lo)
    else:
        c_lo = floor_frac(region_lo) + 1
    if hi_closed:
        c_hi = floor_frac(region_hi)
    else:
        c_hi = ceil_frac(region_hi) - 1
    c_lo = max(c_lo, code_min)
    c_hi = min(c_hi, code_max)
    if c_lo <= c_hi:
        return c_lo, c_hi
    return None


def attribute_winner(chain: list[SourceSpec], safe: RealInterval,
                    witness: Fraction, trace: list[TraceStep]
                    ) -> tuple[Optional[str], Optional[dict]]:
    """用前缀判定的首次 False→True 转换定位“获胜来源”与决策取整步。

    真值在见证点为保密（``safe.contains(witness)`` 为假），而链末
    输出为放行。沿链找第一个使其前缀输出落入放行真实区间的签章步骤：
    该步骤的刻度映射把保密侧取值“取整”到放行侧，即证书所写的
    获胜来源；其取整步记录含刻度、模式、索引与该级精确取值界。
    """
    prev_inside = safe.contains(witness)
    for step in trace:
        cur_inside = safe.contains(step.output_value)
        if not prev_inside and cur_inside:
            cell = quantization_cell(chain[step.stage], step.grid_index)
            return step.source_id, {
                "source": step.source_id,
                "source_name": step.source_name,
                "stage": step.stage,
                "input_value": fmt(step.input_value),
                "output_value": fmt(step.output_value),
                "raw_index": step.raw_index,
                "clamped": step.clamped,
                **cell,
            }
        prev_inside = cur_inside
    # 兜底：链末步骤（理论上不会发生，因为调用方保证链末放行）
    if trace:
        step = trace[-1]
        cell = quantization_cell(chain[step.stage], step.grid_index)
        return step.source_id, {"source": step.source_id, "stage": step.stage, **cell}
    return None, None


@dataclass
class BoundaryRecord:
    """边界台账记录（供范围修订 diff 与规模测量使用）。"""

    bid: str
    coord: Fraction
    kind: str           # "domain" | "safe_endpoint" | "chain_jump"
    seqkey: str
    source_id: Optional[str] = None
    stage: Optional[int] = None
    k: Optional[int] = None

    def to_data(self) -> dict:
        return {
            "bid": self.bid,
            "coord": fmt(self.coord),
            "kind": self.kind,
            "seqkey": self.seqkey,
            "source": self.source_id,
            "stage": self.stage,
            "k": self.k,
        }


@dataclass
class SequenceAnalysis:
    raw_sequence: list[str]
    seqkey: str
    effective: list[SourceSpec]
    coords: list[Fraction]
    cells: list[Cell]
    regions: list[BadRegion]
    boundaries: list[BoundaryRecord]
    criticals: list[CriticalCoord]


def seq_key(sequence: list[str]) -> str:
    return "∅" if not sequence else "·".join(sequence)


def analyze_sequence(policy: Policy, raw_sequence: list[str]) -> SequenceAnalysis:
    chain = normalize_sequence(
        raw_sequence, policy.sources, policy.same_tick_override
    )
    key = seq_key(raw_sequence)
    safe = policy.safe_interval
    dom = policy.domain

    coords_set: set[Fraction] = {dom.lo, dom.hi}
    records: list[BoundaryRecord] = [
        BoundaryRecord(f"domain:lo", dom.lo, "domain", key),
        BoundaryRecord(f"domain:hi", dom.hi, "domain", key),
    ]
    target_values: list[Fraction] = []
    # 阈值端点即使落在定义域外也要参与反向传播（其传播出的链跳变
    # 可能落在定义域内）；但只有定义域内的端点才进入分区与台账。
    if safe.lo is not None:
        target_values.append(safe.lo)
        if dom.lo <= safe.lo <= dom.hi:
            coords_set.add(safe.lo)
            records.append(BoundaryRecord(f"safe:lo", safe.lo, "safe_endpoint", key))
    if safe.hi is not None:
        target_values.append(safe.hi)
        if dom.lo <= safe.hi <= dom.hi:
            coords_set.add(safe.hi)
            records.append(BoundaryRecord(f"safe:hi", safe.hi, "safe_endpoint", key))

    criticals = propagate_critical(chain, target_values, key)
    # 坐标 -> 传播路径（供证书溯源）；分区只保留定义域内断点
    paths_by_coord: dict[Fraction, list[tuple[Jump, ...]]] = {}
    for crit in criticals:
        if not (dom.lo <= crit.coord <= dom.hi):
            continue
        coords_set.add(crit.coord)
        paths_by_coord.setdefault(crit.coord, []).append(crit.path)
        if crit.path:
            first_jump = crit.path[0]
            records.append(BoundaryRecord(
                bid=first_jump.bid,
                coord=crit.coord,
                kind="chain_jump",
                seqkey=key,
                source_id=first_jump.source_id,
                stage=first_jump.stage,
                k=first_jump.k,
            ))

    coords = sorted(coords_set)

    # 构造有序胞列表：每个断点一个点胞，相邻断点之间一个开胞
    ordered_cells: list[Cell] = []
    for idx, c in enumerate(coords):
        truth_ok = safe.contains(c)
        chain_ok = chain_release(chain, safe, c)
        ordered_cells.append(Cell(
            kind="point", lo=c, hi=c, sample=c,
            truth_release=truth_ok, chain_release=chain_ok,
            bad=(chain_ok and not truth_ok),
        ))
        if idx + 1 < len(coords):
            a, b = c, coords[idx + 1]
            mid = (a + b) / 2
            truth_ok = safe.contains(mid)
            chain_ok = chain_release(chain, safe, mid)
            ordered_cells.append(Cell(
                kind="open", lo=a, hi=b, sample=mid,
                truth_release=truth_ok, chain_release=chain_ok,
                bad=(chain_ok and not truth_ok),
            ))

    # 归并相邻误放行胞为极大区间
    regions: list[BadRegion] = []
    run: list[Cell] = []

    def flush(run_cells: list[Cell]) -> None:
        if not run_cells:
            return
        first, last = run_cells[0], run_cells[-1]
        if first.kind == "point":
            r_lo, lo_closed = first.lo, True
        else:
            r_lo, lo_closed = first.lo, False
        if last.kind == "point":
            r_hi, hi_closed = last.hi, True
        else:
            r_hi, hi_closed = last.hi, False
        # 见证点：优先开胞内点（稳健内部见证），否则用点胞坐标
        open_cell = next((c for c in run_cells if c.kind == "open"), None)
        witness = open_cell.sample if open_cell is not None else run_cells[0].sample
        trace = evaluate_trace(chain, witness)
        winner, step = attribute_winner(chain, safe, witness, trace)
        code_range = region_code_range(
            r_lo, r_hi, lo_closed, hi_closed, policy.width
        )
        prov: list[tuple[Jump, ...]] = []
        for bound in (r_lo, r_hi):
            for path in paths_by_coord.get(bound, []):
                if path not in prov:
                    prov.append(path)
        regions.append(BadRegion(
            seqkey=key,
            raw_sequence=list(raw_sequence),
            effective_ids=[s.id for s in chain],
            lo=r_lo, hi=r_hi, lo_closed=lo_closed, hi_closed=hi_closed,
            witness=witness,
            cells=list(run_cells),
            trace=trace,
            winner_source=winner,
            decisive_step=step,
            code_range=code_range,
            critical_paths=prov,
        ))

    for cell in ordered_cells:
        if cell.bad:
            run.append(cell)
        else:
            flush(run)
            run = []
    flush(run)

    # 边界台账去重（同一 bid 可能由多个目标路径产生）
    seen_bids: set[str] = set()
    uniq_records: list[BoundaryRecord] = []
    for rec in records:
        dedup_key = (rec.seqkey, rec.bid, fmt(rec.coord))
        if dedup_key in seen_bids:
            continue
        seen_bids.add(dedup_key)
        uniq_records.append(rec)

    return SequenceAnalysis(
        raw_sequence=list(raw_sequence),
        seqkey=key,
        effective=chain,
        coords=coords,
        cells=ordered_cells,
        regions=regions,
        boundaries=uniq_records,
        criticals=criticals,
    )


@dataclass
class PolicyEnumeration:
    policy: Policy
    analyses: list[SequenceAnalysis]

    @property
    def all_regions(self) -> list[tuple[SequenceAnalysis, BadRegion]]:
        return [(a, r) for a in self.analyses for r in a.regions]

    def boundary_records(self) -> list[BoundaryRecord]:
        out: list[BoundaryRecord] = []
        for a in self.analyses:
            out.extend(a.boundaries)
        return out


def enumerate_policy(policy: Policy) -> PolicyEnumeration:
    analyses = [analyze_sequence(policy, seq) for seq in policy.sequences]
    return PolicyEnumeration(policy=policy, analyses=analyses)
