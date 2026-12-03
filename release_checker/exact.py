"""精确有理算术与闭/开真实区间。

整个检查器不使用 float：所有刻度、偏移、阈值、断点与取值界都以
``fractions.Fraction`` 表示，从而在大位宽（W=128/256）下仍给出数学上
精确的端点与闭开性结论。
"""

from __future__ import annotations

from dataclasses import dataclass
from fractions import Fraction
from typing import Optional, Union

#: 可被解析为精确有理数的输入类型
Rat = Union[int, str, Fraction]


def fr(value: Rat) -> Fraction:
    """把 int / ``"3/2"`` / ``"1.5"`` / Fraction 统一成 Fraction。

    JSON 中有理数一律写成字符串或整数，避免浮点污染端点。
    """
    if isinstance(value, Fraction):
        return value
    if isinstance(value, int):
        return Fraction(value)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            raise ValueError("空有理数")
        # Fraction 原生支持 "a/b" 与十进制小数字符串，且绝不走 float
        return Fraction(text)
    raise TypeError(f"无法解释为精确有理数: {value!r}")


def fmt(value: Optional[Fraction]) -> Optional[str]:
    """有理数的规范字符串：整数不带分母，其余保留 ``n/d``。"""
    if value is None:
        return None
    if value.denominator == 1:
        return str(value.numerator)
    return f"{value.numerator}/{value.denominator}"


def ceil_div(numerator: int, denominator: int) -> int:
    """``ceil(numerator / denominator)``，分母必须为正。"""
    return -((-numerator) // denominator)


def floor_frac(value: Fraction) -> int:
    return value.numerator // value.denominator


def ceil_frac(value: Fraction) -> int:
    return ceil_div(value.numerator, value.denominator)


@dataclass(frozen=True)
class RealInterval:
    """真实区间，端点可为无穷；每个端点独立声明左闭/右闭。

    例如题面中的 ``(-∞, T]`` 写作
    ``RealInterval(None, T, False, True)``（左无界、右闭）。
    """

    lo: Optional[Fraction]
    hi: Optional[Fraction]
    lo_inclusive: bool = True
    hi_inclusive: bool = True

    def contains(self, v: Fraction) -> bool:
        if self.lo is not None:
            if v < self.lo or (v == self.lo and not self.lo_inclusive):
                return False
        if self.hi is not None:
            if v > self.hi or (v == self.hi and not self.hi_inclusive):
                return False
        return True

    def endpoint_strings(self) -> dict:
        return {
            "lo": fmt(self.lo),
            "hi": fmt(self.hi),
            "lo_inclusive": self.lo_inclusive,
            "hi_inclusive": self.hi_inclusive,
        }

    @classmethod
    def from_data(cls, data: dict) -> "RealInterval":
        lo = data.get("lo")
        hi = data.get("hi")
        return cls(
            lo=None if lo is None else fr(lo),
            hi=None if hi is None else fr(hi),
            lo_inclusive=bool(data.get("lo_inclusive", True)),
            hi_inclusive=bool(data.get("hi_inclusive", True)),
        )

    def to_data(self) -> dict:
        return self.endpoint_strings()

    def notation(self) -> str:
        left = "[" if self.lo_inclusive else "("
        right = "]" if self.hi_inclusive else ")"
        lo_s = "-∞" if self.lo is None else fmt(self.lo)
        hi_s = "+∞" if self.hi is None else fmt(self.hi)
        return f"{left}{lo_s}, {hi_s}{right}"


# 取整模式（三种定点刻度各自声明）
ROUND_MODES = ("half_up", "half_even", "half_down", "floor", "ceil")


def quantize_index(z: Fraction, tick: Fraction, mode: str) -> int:
    """把 ``z`` 量化到刻度网格 ``tick * k`` 的整数索引 ``k``。

    决胜（tie）点恰在两半格处，闭开性与取整方向在这里精确处理：

    - ``half_up``   : 决胜点向 +∞ 侧索引（非负域即向上取）
    - ``half_down`` : 决胜点向 -∞ 侧索引
    - ``half_even`` : 决胜点取偶数索引
    - ``floor``     : 向下取整
    - ``ceil``      : 向上取整
    """
    if tick <= 0:
        raise ValueError(f"刻度步长必须为正: {fmt(tick)}")
    ratio = z / tick
    if mode == "floor":
        return floor_frac(ratio)
    if mode == "ceil":
        return ceil_frac(ratio)
    if mode in ("half_up", "half_down", "half_even"):
        # 精确判定是否落在半格决胜点：2*ratio 为奇整数
        twice = 2 * ratio
        is_tie = twice.denominator == 1 and twice.numerator % 2 != 0
        if is_tie:
            lower = floor_frac(ratio)  # 相邻两索引 lower 与 lower+1
            if mode == "half_up":
                return lower + 1
            if mode == "half_down":
                return lower
            # half_even：二选一取偶数
            return lower if lower % 2 == 0 else lower + 1
        # 非决胜点：最近网格，等价于 floor(ratio + 1/2)
        return floor_frac(ratio + Fraction(1, 2))
    raise ValueError(f"未知取整模式: {mode}")
