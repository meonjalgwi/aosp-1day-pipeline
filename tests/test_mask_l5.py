"""scripts/mask_l5.py --check 의 evaluation/**/result.json 확인 (#79 서진 리뷰)."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mask_l5", ROOT / "scripts/mask_l5.py")
mask_l5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mask_l5)


def _write(d: Path, name: str, doc) -> None:
    (d / name).mkdir(parents=True, exist_ok=True)
    (d / name / "result.json").write_text(json.dumps(doc), encoding="utf-8")


def test_aggregate_only_passes(tmp_path: Path):
    _write(tmp_path, "reach", {"summary": {"status": {"resolved": 13}}, "rows_file": "output/reach/rows.json"})
    _write(tmp_path, "baseline", {"summary": {}, "rules": [{"cve": "CVE-1", "grep_hits": 3}]})
    assert mask_l5.result_violations(tmp_path) == []


def test_rows_and_locations_fail(tmp_path: Path):
    _write(tmp_path, "reach", {"summary": {}, "rows": [{"id": "CVE-1:abc", "cve_id": "CVE-1",
                                                         "call_path": [{"cls": "A"}]}]})
    bad = mask_l5.result_violations(tmp_path)
    assert any("rows" in b for b in bad)
    assert any("CVE-1:abc" in b for b in bad)
    assert any("call_path" in b for b in bad)
