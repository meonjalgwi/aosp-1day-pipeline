"""scripts/mask_l5.py --check (#79 리뷰: 부분 마스킹·evaluation 결과 누출 회귀 테스트)."""
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("mask_l5", ROOT / "scripts/mask_l5.py")
mask_l5 = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mask_l5)
MASK = mask_l5.MASK


def _cand(i: str, **kw) -> dict:
    c = {"id": i, "cve_id": "CVE-1", "file": "a/B.java", "cls": "B", "method": "m()", "line": 3,
         "snippet": "sink(x)", "call_path": [{"cls": "B", "method": "m"}], "note": "원문"}
    c.update(kw)
    return c


def _masked(i: str) -> dict:
    return mask_l5.scrub(_cand(i)) | {"id": i, "masked": True}


def _setup(tmp: Path, cands: list[dict], labels: dict, results: dict | None = None) -> list[str]:
    out, ev = tmp / "out", tmp / "evaluation"
    out.mkdir()
    ev.mkdir()
    (out / "candidates.json").write_text(json.dumps({"candidates": cands}), encoding="utf-8")
    (out / "labels.json").write_text(json.dumps({"labels": labels}), encoding="utf-8")
    for rel, doc in (results or {}).items():
        (ev / rel).parent.mkdir(parents=True, exist_ok=True)
        (ev / rel).write_text(json.dumps(doc), encoding="utf-8")
    return ["--check", "--dir", str(out), "--eval-dir", str(ev), "--map", str(tmp / "map.json")]


def test_fully_masked_passes(tmp_path: Path):
    args = _setup(tmp_path, [_cand("CVE-1:fp1"), _masked("CVE-1:masked-1")],
                  {"CVE-1:fp1": {"label": "fp"}, "CVE-1:masked-1": {"label": "tp", "note": MASK}},
                  {"reach/result.json": {"summary": {"status": {"resolved": 1}}, "rows_file": "output/x"}})
    assert mask_l5.main(args) == 0


def test_partial_masking_fails(tmp_path: Path):
    # file 만 지우고 method·snippet·call_path 가 남은 비공개 후보는 실패해야 함
    part = _masked("CVE-1:masked-1") | {"method": "m()", "snippet": "sink(x)", "call_path": [{"cls": "B"}]}
    args = _setup(tmp_path, [part], {"CVE-1:masked-1": {"label": "tp"}})
    assert mask_l5.main(args) == 1
    leaked = mask_l5.leaked_keys(part)
    assert {"method", "snippet", "call_path"} <= set(leaked)


def test_unmasked_label_note_fails(tmp_path: Path):
    args = _setup(tmp_path, [_masked("CVE-1:masked-1")], {"CVE-1:masked-1": {"label": "hold", "note": "원문 위치"}})
    assert mask_l5.main(args) == 1


def test_evaluation_rows_and_candidates_fail(tmp_path: Path):
    args = _setup(tmp_path, [], {}, {
        "reach/result.json": {"summary": {}, "rows": [_cand("CVE-1:abc")]},
        "holdout/candidates.json": {"candidates": [_cand("CVE-1:def")]},
    })
    assert mask_l5.main(args) == 1
    bad = mask_l5.result_violations(tmp_path / "evaluation")
    assert any("rows" in b for b in bad)
    assert any("holdout/candidates.json" in b for b in bad)
    assert any("call_path" in b for b in bad)


def test_patterns_with_patch_locations_pass(tmp_path: Path):
    # patterns·sources 의 패치 위치(공개 패치 정보)는 후보가 아니므로 통과
    args = _setup(tmp_path, [], {}, {"holdout/patterns/CVE-1.json": {"guard": {"file": "a/B.java", "snippet": "x"}}})
    assert mask_l5.main(args) == 0
