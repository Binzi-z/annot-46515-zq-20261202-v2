"""一键运行：全部单元/穷举/规模测试 + 检查器出证书 + 规模基准。

用法（仓库根目录，Windows Python 标准库即可）：

    python run_all.py

退出码 0 表示全部测试通过且所有证书复核成功。产物写入 ``artifacts/``。
"""

from __future__ import annotations

import json
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

ARTIFACTS = ROOT / "artifacts"


def run_tests() -> tuple[bool, dict]:
    loader = unittest.TestLoader()
    suite = loader.discover(str(ROOT / "tests"), pattern="test_*.py")
    runner = unittest.TextTestRunner(verbosity=2, stream=sys.stdout)
    started = time.perf_counter()
    result = runner.run(suite)
    elapsed = time.perf_counter() - started
    summary = {
        "tests_run": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "seconds": round(elapsed, 2),
        "ok": result.wasSuccessful(),
    }
    return result.wasSuccessful(), summary


def run_checker() -> tuple[bool, dict]:
    from release_checker.cli import main as cli_main
    code = cli_main([
        "--spec", str(ROOT / "specs" / "synthetic_policy.json"),
        "--out", str(ARTIFACTS),
    ])
    report_path = ARTIFACTS / "report.json"
    report = json.loads(report_path.read_text(encoding="utf-8")) if report_path.exists() else {}
    return code == 0, report.get("summary", {})


def run_scale_bench() -> tuple[bool, dict]:
    proc = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "scale_bench.py")],
        cwd=str(ROOT), capture_output=True, text=True, encoding="utf-8",
        errors="replace",
    )
    sys.stdout.write(proc.stdout or "")
    if proc.returncode != 0:
        sys.stdout.write(proc.stderr or "")
    scale_path = ARTIFACTS / "scale_report.json"
    scale = json.loads(scale_path.read_text(encoding="utf-8")) if scale_path.exists() else {}
    return proc.returncode == 0, scale


def main() -> int:
    ARTIFACTS.mkdir(exist_ok=True)
    print("#" * 78)
    print("# 1/3 独立小穷举 + 单元 + 规模断言 (unittest discover tests/)")
    print("#" * 78)
    tests_ok, tests_summary = run_tests()

    print("\n" + "#" * 78)
    print("# 2/3 纯数据检查器：枚举误放行区间并生成/复核证书")
    print("#" * 78)
    checker_ok, checker_summary = run_checker()

    print("\n" + "#" * 78)
    print("# 3/3 规模测试：一条范围修订实际变化的边界数")
    print("#" * 78)
    scale_ok, scale_report = run_scale_bench()

    headline = {
        "tests": tests_summary,
        "checker": checker_summary,
        "scale_headline": {
            "width": scale_report.get("scale_revision_report", {}).get("width"),
            "changed_boundary_count": scale_report.get(
                "scale_revision_report", {}).get("changed_boundary_count"),
            "width_sweep": [
                {"width": r["width"], "changed": r["changed_boundary_count"]}
                for r in scale_report.get("width_sweep", [])
            ],
            "naive_w20_seconds": scale_report.get("naive_scan_w20", {}).get("seconds"),
        },
        "all_ok": tests_ok and checker_ok and scale_ok,
    }
    (ARTIFACTS / "run_all_report.json").write_text(
        json.dumps(headline, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print("\n" + "=" * 78)
    print("运行汇总:")
    print(json.dumps(headline, ensure_ascii=False, indent=2))
    print("=" * 78)
    return 0 if headline["all_ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
