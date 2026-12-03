"""独立对照预言机（仅用于小位宽穷举验证，绝不参与生产枚举）。

这里用最直白的方式逐点实现策略语义：

- ``brute_force_codes`` : 枚举 W 位无符号码字 ``0..2**W-1`` 每一个整数，
  直接顺序套用每个来源的量化（用独立编写的半格判定），比对真值区间；
- ``brute_force_lattice`` : 在分母为公共刻度倍数的有理点阵上逐点扫描，
  覆盖不含整数码字的纯边界细条；
- ``oracle_bad_codes`` / ``oracle_bad_points`` 返回误放行点集。

与 ``engine.py`` 的断点传播实现路径完全不同，用于交叉验证枚举器的
完备性与闭开性。
"""

from __future__ import annotations

from fractions import Fraction
from typing import Optional, Sequence

from .exact import RealInterval
from .model import Policy, SourceSpec, normalize_sequence


def _independent_quantize(v: Fraction, src: SourceSpec) -> Fraction:
    """逐点量化的独立实现：直接枚举相邻网格索引并按模式决胜。"""
    z = v + src.offset
    q = src.tick
    # 用 floor 取得所在网格，再在 k-1..k+1 三个相邻级里按模式选择
    base = (z / q).numerator // (z / q).denominator  # floor(z/q)
    candidates = [base - 1, base, base + 1]
    ratio = z / q
    twice = 2 * ratio
    tie = twice.denominator == 1 and twice.numerator % 2 != 0
    if src.rounding == "floor":
        k = base
    elif src.rounding == "ceil":
        k = base + (0 if ratio.denominator == 1 else 1)
    elif tie:
        lower = base
        if src.rounding == "half_up":
            k = lower + 1
        elif src.rounding == "half_down":
            k = lower
        else:  # half_even
            k = lower if lower % 2 == 0 else lower + 1
    else:
        # 非决胜：取最近（base 或 base+1 中距离近者；精确比较）
        d0 = abs(z - q * base)
        d1 = abs(z - q * (base + 1))
        k = base if d0 <= d1 else base + 1
    k_max = src.k_max
    if k_max is not None:
        k = min(max(k, 0), k_max)
    return q * k


def oracle_chain_release(policy: Policy, raw_sequence: Sequence[str],
                         v: Fraction, override: Optional[str] = None) -> bool:
    """直接逐点计算实现链放行判定（独立于 engine.chain_release）。"""
    mode = policy.same_tick_override if override is None else override
    chain = normalize_sequence(raw_sequence, policy.sources, mode)
    cur = Fraction(v)
    for src in chain:
        cur = _independent_quantize(cur, src)
    return policy.safe_interval.contains(cur)


def oracle_truth_release(policy: Policy, v: Fraction) -> bool:
    return policy.safe_interval.contains(v)


def oracle_is_bad(policy: Policy, raw_sequence: Sequence[str], v: Fraction,
                  override: Optional[str] = None) -> bool:
    """误放行 = 实现放行 且 真值保密。"""
    return (
        oracle_chain_release(policy, raw_sequence, v, override)
        and not oracle_truth_release(policy, v)
    )


def brute_force_codes(policy: Policy, raw_sequence: Sequence[str],
                      override: Optional[str] = None) -> set[int]:
    """枚举全部 W 位整数码字，返回误放行码字集合。"""
    bad: set[int] = set()
    for x in range(1 << policy.width):
        if oracle_is_bad(policy, raw_sequence, Fraction(x), override):
            bad.add(x)
    return bad


def brute_force_lattice(policy: Policy, raw_sequence: Sequence[str],
                        denom: int, override: Optional[str] = None) -> list[Fraction]:
    """在 ``k/denom`` 有理点阵（覆盖定义域）上枚举所有误放行点。

    ``denom`` 取各刻度分母与偏移分母的公倍数即可让所有决胜点落在点阵上；
    测试中也可直接给一个足够大的公共分母。
    """
    d = policy.domain
    lo = d.lo if d.lo is not None else Fraction(0)
    hi = d.hi if d.hi is not None else Fraction((1 << policy.width) - 1)
    start = ceil_index(lo, denom, inclusive=d.lo_inclusive)
    end = floor_index(hi, denom, inclusive=d.hi_inclusive)
    bad: list[Fraction] = []
    for k in range(start, end + 1):
        v = Fraction(k, denom)
        if oracle_is_bad(policy, raw_sequence, v, override):
            bad.append(v)
    return bad


def ceil_index(bound: Fraction, denom: int, inclusive: bool) -> int:
    """点阵索引 k 使 ``k/denom`` 满足与 bound 的闭开关系。"""
    scaled = bound * denom  # Fraction
    if inclusive:
        return -((-scaled.numerator) // scaled.denominator)  # ceil
    # 严格 > bound：最小整数 k 满足 k > bound*denom
    return scaled.numerator // scaled.denominator + 1


def floor_index(bound: Fraction, denom: int, inclusive: bool) -> int:
    scaled = bound * denom
    if inclusive:
        return scaled.numerator // scaled.denominator  # floor
    # 严格 < bound：最大整数 k 满足 k < bound*denom
    return -((-scaled.numerator) // scaled.denominator) - 1
