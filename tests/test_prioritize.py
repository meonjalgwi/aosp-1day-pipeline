"""M7 후보 우선순위 (aosp1day/prioritize.py, aosp1day/llm.py)."""
import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")

from aosp1day import prioritize  # noqa: E402
from aosp1day.config import LlmConfig  # noqa: E402
from aosp1day.llm import ClaudeCliClient, LlmUnavailable, ManualClient, parse_json_text  # noqa: E402

SRC = "package x;\nclass Svc {\n  void a() {\n    sinkA();\n  }\n  void b() {\n    sinkB();\n  }\n}\n"


@pytest.fixture()
def root(tmp_path: Path) -> Path:
    (tmp_path / "x").mkdir()
    (tmp_path / "x/Svc.java").write_text(SRC)
    return tmp_path


def _c(k, line, method):
    return {"id": f"CVE-1:{k}", "cve_id": "CVE-1", "rule_id": "r", "template_id": "perm_guard", "file": "x/Svc.java",
            "cls": "Svc", "method": method, "line": line, "api": "sink",
            "missing_check": {"kind": "guard", "guard_types": ["PERMISSION"]}}


def test_parse_json_text():
    assert parse_json_text('설명\n```json\n{"a": 1}\n```') == {"a": 1}
    assert parse_json_text('앞 {"a": 2} 뒤') == {"a": 2}


def test_rule_only_when_no_llm(root: Path, tmp_path: Path):
    cands = [_c("a", 4, "a()"), _c("b", 7, "b()")]
    r = prioritize.rank(cands, root=root, client=None, patterns_dir=tmp_path,
                        reach_rows={"CVE-1:a": {"status": "none"}, "CVE-1:b": {"status": "resolved"}})
    assert [x["id"] for x in r["candidates"]] == ["CVE-1:b", "CVE-1:a"]
    assert r["llm_used"] == 0


def test_manual_answers_and_prompt_has_no_label(root: Path, tmp_path: Path):
    work = tmp_path / "llm"
    (work / "answers").mkdir(parents=True)
    (work / "answers/CVE-1_a.json").write_text(json.dumps(
        {"app_reachable": "yes", "check_missing": "yes", "impact": "high", "priority": 5, "reason": "근거"}))
    client = ManualClient(LlmConfig(provider="manual"), work)
    cands = [_c("a", 4, "a()"), _c("b", 7, "b()")]
    r = prioritize.rank(cands, root=root, client=client, patterns_dir=tmp_path,
                        reach_rows={"CVE-1:a": {"status": "unknown"}, "CVE-1:b": {"status": "unknown"}})
    top = r["candidates"][0]
    assert top["id"] == "CVE-1:a" and top["llm_score"] == 2 + 2 + 2 + 5 and top["status"] == "inferred"
    assert r["llm_used"] == 1 and len(r["llm_errors"]) == 1           # b 는 답 파일 없음 → 규칙 점수만
    prompt = (work / "prompts/CVE-1_a.md").read_text(encoding="utf-8")
    assert "sinkA();" in prompt and "tp" not in prompt.split("## 후보")[1].split("```")[0]
    ev = prioritize.evaluate(r, {"labels": {"CVE-1:a": {"label": "tp"}}})
    assert ev["tp_hold_ranks"] == [1]


def test_bad_answer_is_rejected(root: Path, tmp_path: Path):
    work = tmp_path / "llm"
    (work / "answers").mkdir(parents=True)
    (work / "answers/CVE-1_a.json").write_text('{"app_reachable": "maybe"}')
    r = prioritize.rank([_c("a", 4, "a()")], root=root, client=ManualClient(LlmConfig(provider="manual"), work),
                        patterns_dir=tmp_path)
    assert r["llm_used"] == 0 and r["llm_errors"]


def test_method_code_follows_name_when_lines_shift(root: Path):
    assert "sinkB();" in prioritize.method_code(root, "x/Svc.java", 3, "b()")


def test_claude_cli_missing(monkeypatch):
    monkeypatch.setattr("shutil.which", lambda _: None)
    with pytest.raises(LlmUnavailable):
        ClaudeCliClient(LlmConfig(provider="claude-cli")).generate_structured("x", prioritize.QUESTION_SCHEMA)
