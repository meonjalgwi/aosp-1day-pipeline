"""scripts/eval_holdout2.py 의 raw 소스 URL·M5 집계 회귀 테스트."""

import importlib.util
import json
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("eval_holdout2", ROOT / "scripts/eval_holdout2.py")
MODULE = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(MODULE)


def test_raw_url_quotes_path_but_keeps_slashes() -> None:
    assert MODULE.raw_url("https://raw.example/repo/", "abc", "a b/C.java") == (
        "https://raw.example/repo/abc/a%20b/C.java"
    )


def test_m5_summary_matches_holdout_definitions() -> None:
    cases = [
        {"cve": "A", "gt_type_final": "GUARD_ADDITION"},
        {"cve": "B", "gt_type_final": "PRECONDITION_ADDITION"},
        {"cve": "C", "gt_type_final": "OTHER"},
        {"cve": "D", "gt_type_final": "OTHER"},
    ]
    rows = [
        {"cve": "A", "gt": "GUARD_ADDITION", "template": "perm_guard", "validation": "PASS"},
        {"cve": "B", "gt": "PRECONDITION_ADDITION", "template": "api_guard", "validation": "WARN"},
        {"cve": "C", "gt": "OTHER", "template": "api_guard", "validation": "PASS"},
        {"cve": "D", "gt": "OTHER", "template": None, "validation": "NO_RULE"},
    ]
    got = MODULE.m5_summary(cases, rows)
    assert got == {
        "rules_tried": 3,
        "status": {"PASS": 2, "WARN": 1},
        "adoption_rate": 0.667,
        "supported_gt": 2,
        "fix_site_found_pass": 1,
        "fix_site_recall_pass": 0.5,
        "fix_site_recall_pass_or_warn": 1.0,
        "other_passed_validation": ["C"],
    }


def test_portable_pattern_replaces_local_source_path() -> None:
    pattern = {"analysis": {"sources": r"C:\\Users\\name\\worktree\\sources\\CVE-1"}}
    got = MODULE.portable_pattern(pattern, "CVE-1")
    assert got["analysis"]["sources"] == "evaluation/holdout2/sources/CVE-1"


def test_committed_m5_result_is_complete_and_consistent() -> None:
    folder = ROOT / "evaluation/holdout2"
    truth = json.loads((folder / "ground_truth.json").read_text(encoding="utf-8"))["cases"]
    result = json.loads((folder / "m5_evaluation.json").read_text(encoding="utf-8"))
    assert len(result["cases"]) == len(truth) == 41
    assert result["validation"] == MODULE.m5_summary(truth, result["cases"])
    assert len(list((folder / "patterns").glob("CVE-*.json"))) == 41
    assert len(list((folder / "logs").glob("CVE-*.validate.log"))) == 41
    for path in (folder / "patterns").glob("CVE-*.json"):
        pattern = json.loads(path.read_text(encoding="utf-8"))
        assert pattern["analysis"]["sources"] == f"evaluation/holdout2/sources/{path.stem}"
