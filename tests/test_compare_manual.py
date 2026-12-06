"""수동 정답 비교 스크립트: 기준선 2건은 모든 항목이 일치해야 한다."""

import importlib.util
import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")

ROOT = Path(__file__).resolve().parents[1]


def test_baseline_cases_match(tmp_path):
    spec = importlib.util.spec_from_file_location("cmp", ROOT / "scripts" / "compare_manual.py")
    cmp = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cmp)
    cmp.main(["--inventory", str(tmp_path / "none.json"), "--out", str(tmp_path / "c")])
    data = json.loads((tmp_path / "c.json").read_text(encoding="utf-8"))
    got = {r["cve"]: (r["ok"], r["checks"], r["detection"]["status"]) for r in data["compared"]}
    assert set(got) == {"CVE-2023-40105", "CVE-2024-0037"}
    assert all(ok == checks and status == "PASS" for ok, checks, status in got.values())
    assert "불일치 목록" in (tmp_path / "c.md").read_text(encoding="utf-8")
