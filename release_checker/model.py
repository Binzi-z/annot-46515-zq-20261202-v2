"""策略数据模型：签章来源、三种定点刻度、阈值真实区间、签章序列。

策略完全由数据描述（JSON / dict），检查器代码不内置任何具体阈值或
来源参数——这是“纯数据检查器”的含义：同一引擎可复核任意合成策略。
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from fractions import Fraction
from pathlib import Path
from typing import Iterable, Optional, Union

from .exact import ROUND_MODES, RealInterval, fr, fmt


@dataclass(frozen=True)
class SourceSpec:
    """一个签章来源给出的“最大公开强度”定点刻度映射。

    属性
    ----
    id: 来源稳定标识（证书中写获胜来源用）
    tick: 定点刻度步长 q（原始输入单位下的精确有理数）；三种刻度即三个不同 q
    rounding: 取整/决胜模式，见 exact.quantize_index
    offset: 一致性偏移 δ，量化前加到输入上（校准偏置）
    width: 来源码字位宽 w；量化索引钳制到 ``[0, 2**w - 1]``（无符号饱和）
    """

    id: str
    name: str
    tick: object
    rounding: str = "half_up"
    offset: object = 0
    width: Optional[int] = None

    def __post_init__(self) -> None:
        # frozen dataclass 中用 object.__setattr__ 固化为 Fraction
        object.__setattr__(self, "tick", fr(self.tick))
        object.__setattr__(self, "offset", fr(self.offset))
        if self.tick <= 0:
            raise ValueError(f"来源 {self.id} 的刻度步长必须为正")
        if self.rounding not in ROUND_MODES:
            raise ValueError(f"来源 {self.id} 未知取整模式 {self.rounding}")
        if self.width is not None and self.width <= 0:
            raise ValueError(f"来源 {self.id} 位宽必须为正整数")

    @property
    def k_max(self) -> Optional[int]:
        return None if self.width is None else (1 << self.width) - 1

    def to_data(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "tick": fmt(self.tick),
            "rounding": self.rounding,
            "offset": fmt(self.offset),
            "width": self.width,
        }


@dataclass
class Policy:
    """合成离线发布策略（待审查对象）。"""

    name: str
    width: int
    domain: RealInterval
    safe_interval: RealInterval
    sources: dict[str, SourceSpec]
    sequences: list[list[str]] = field(default_factory=list)
    same_tick_override: str = "last"  # "last"=同刻后签覆盖；"compose"=全部复合
    revision: str = "v1"
    case: str = ""

    def source(self, source_id: str) -> SourceSpec:
        try:
            return self.sources[source_id]
        except KeyError as exc:
            raise KeyError(f"序列引用了未定义的签章来源: {source_id!r}") from exc

    def to_data(self) -> dict:
        return {
            "policy": "synthetic-offline-release",
            "name": self.name,
            "revision": self.revision,
            "case": self.case,
            "width": self.width,
            "domain": self.domain.to_data(),
            "safe_interval": self.safe_interval.to_data(),
            "same_tick_override": self.same_tick_override,
            "sources": [s.to_data() for s in self.sources.values()],
            "sequences": self.sequences,
        }


def normalize_sequence(
    sequence: Iterable[str],
    sources: dict[str, SourceSpec],
    same_tick_override: str = "last",
) -> list[SourceSpec]:
    """把原始签章 id 序列归一化为实际生效的映射链。

    两条规则必须区分：

    - **重复签章**：序列中的每个签章事件都按顺序复合
      （``M_last ∘ ... ∘ M_first``）；同一来源出现多次就施加多次
      映射（量化通常非幂等，顺序/重复会改变保密结论）。
    - **同刻覆盖**：当 ``same_tick_override == "last"`` 时，若多个
      *不同来源*共用同一刻度 ``tick``（同一定点刻度），该刻度上
      最后签署的来源覆盖更早的同刻来源：只保留“该刻度最后签署的
      那个来源”的全部出现步骤，其余同刻异源步骤剔除；不同刻度的
      步骤保持原相对顺序。``"compose"`` 则保留全部步骤依次复合
      （用于对照）。
    """
    ids = list(sequence)
    for sid in ids:
        if sid not in sources:
            raise KeyError(f"序列引用了未定义的签章来源: {sid!r}")
    if same_tick_override == "compose":
        return [sources[sid] for sid in ids]
    if same_tick_override != "last":
        raise ValueError(f"未知 same_tick_override 策略: {same_tick_override}")

    # 每个刻度：找出最后签署的那个来源（按其最后一次出现位置）作为同刻赢家
    winner_by_tick: dict[Fraction, str] = {}
    last_pos_of_source: dict[str, int] = {}
    for pos, sid in enumerate(ids):
        last_pos_of_source[sid] = pos
    for sid in ids:
        tick = sources[sid].tick
        if tick not in winner_by_tick:
            winner_by_tick[tick] = sid
        else:
            incumbent = winner_by_tick[tick]
            if last_pos_of_source[sid] > last_pos_of_source[incumbent]:
                winner_by_tick[tick] = sid
    keep_sources = set(winner_by_tick.values())
    return [sources[sid] for sid in ids if sid in keep_sources]


def policy_from_data(data: dict) -> Policy:
    sources = {
        item["id"]: SourceSpec(
            id=item["id"],
            name=item.get("name", item["id"]),
            tick=item["tick"],
            rounding=item.get("rounding", "half_up"),
            offset=item.get("offset", 0),
            width=item.get("width"),
        )
        for item in data["sources"]
    }
    sequences = [list(seq) for seq in data.get("sequences", [])]
    width = int(data["width"])
    domain = RealInterval.from_data(data.get("domain", {
        "lo": "0",
        "hi": str((1 << width) - 1),
        "lo_inclusive": True,
        "hi_inclusive": True,
    }))
    safe = RealInterval.from_data(data["safe_interval"])
    return Policy(
        name=data.get("name", "未命名合成策略"),
        width=width,
        domain=domain,
        safe_interval=safe,
        sources=sources,
        sequences=sequences,
        same_tick_override=data.get("same_tick_override", "last"),
        revision=data.get("revision", "v1"),
        case=data.get("case", ""),
    )


def load_policy(path: Union[str, Path]) -> Policy:
    """从 UTF-8 JSON 装载策略（Windows 下显式编码）。"""
    text = Path(path).read_text(encoding="utf-8")
    return policy_from_data(json.loads(text))


def dump_policy(policy: Policy, path: Union[str, Path]) -> None:
    Path(path).write_text(
        json.dumps(policy.to_data(), ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
