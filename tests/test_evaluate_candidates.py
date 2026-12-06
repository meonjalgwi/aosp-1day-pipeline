import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("ev", ROOT / "scripts" / "evaluate_candidates.py")
ev = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ev)


def test_precision_by_track_excludes_hold_and_splits_track_c():
    cands = {"rules": [{"cve": "X", "template_id": "perm_guard", "validation": "PASS"}],
             "candidates": [
                 {"id": "a", "cve_id": "X", "template_id": "perm_guard"},
                 {"id": "b", "cve_id": "X", "template_id": "perm_guard"},
                 {"id": "c", "cve_id": "X", "template_id": "perm_guard"},
                 {"id": "d", "cve_id": "Y", "template_id": "api_usage"}]}
    labels = {"labels": {"a": {"label": "tp"}, "b": {"label": "fp", "fp_reason": "INTERNAL_ONLY"},
                         "c": {"label": "hold"}, "d": {"label": "tp"}}}
    e = ev.evaluate(cands, labels, None)
    ab = e["accuracy"]["track_A_B"]
    assert (ab["tp"], ab["fp"], ab["hold"], ab["precision"]) == (1, 1, 1, 0.5)
    assert e["accuracy"]["tracks"]["C"]["precision"] == 1.0
    assert e["fp_reasons"]["all"] == {"INTERNAL_ONLY": 1}
    assert e["rule_validity"]["rules_pass"] == 1
    assert "Precision" in ev.to_markdown({**e, "scan": []})
