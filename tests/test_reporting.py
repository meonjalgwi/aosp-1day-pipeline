"""M9 후보 보고서 (aosp1day/reporting.py)."""
import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")  # analysis 선택 의존성 (pip install -e ".[analysis]")

from aosp1day import reporting  # noqa: E402

DOC = {
    "aosp_revision": "008444ab4b0b846a884dcbe6de97d8d5cd4e7451", "revision_matches": True,
    "rules": [{"cve": "CVE-2023-0001", "rule_id": "CVE-2023-0001-perm_guard", "template_id": "perm_guard",
               "validation": "PASS", "files_parsed": 1, "files_in_scope": 9, "candidates": 3}],
    "excluded": [],
    "candidates": [
        {"id": f"CVE-2023-0001:{k}", "cve_id": "CVE-2023-0001", "rule_id": "CVE-2023-0001-perm_guard",
         "template_id": "perm_guard", "file": f"services/x/Secret{k}.java", "cls": f"Secret{k}", "method": "run()",
         "line": 10, "api": "sink", "receiver": "", "snippet": f"secretSnippet{k}();",
         "missing_check": {"kind": "guard", "guard_types": ["PERMISSION"]}, "reason": "missing_guard_before_sink"}
        for k in ("a", "b", "c")],
}
LABELS = {"labels": {"CVE-2023-0001:a": {"label": "tp", "note": "L5 비공개"},
                     "CVE-2023-0001:b": {"label": "fp", "fp_reason": "INTERNAL_ONLY", "note": "내부 전용"}}}
REACH = {"rows": [{"id": "CVE-2023-0001:a", "status": "resolved"}, {"id": "CVE-2023-0001:b", "status": "none"}]}


def test_build_private():
    rep = reporting.build(DOC, labels_doc=LABELS, reach_doc=REACH)
    s = rep["summary"]
    assert s["candidates"] == 3 and s["after_reach_filter"] == 2
    assert s["reachability"] == {"resolved": 1, "none": 1, "미측정": 1}
    md = reporting.render_markdown(rep)
    assert "Secreta.java" in md and "PERMISSION" in md


def test_public_masks_everything_but_fp(tmp_path: Path):
    rep = reporting.build(DOC, labels_doc=LABELS, reach_doc=REACH, public=True)
    paths = reporting.write(rep, tmp_path)
    assert [p.name for p in paths] == ["report_public.md", "report_public.json"]
    text = "".join(p.read_text(encoding="utf-8") for p in paths)
    for leak in ("Secreta", "secretSnippeta", "Secretc", "secretSnippetc", "L5 비공개"):
        assert leak not in text            # tp·미검토 후보의 위치·코드·메모는 없음
    assert "Secretb" in text               # fp 는 남김
    items = {c["id"]: c for c in json.loads(paths[1].read_text(encoding="utf-8"))["candidates"]}
    assert items["CVE-2023-0001:a"]["masked"] and items["CVE-2023-0001:a"]["label"] == "tp"
    assert not items["CVE-2023-0001:b"]["masked"]


def test_candidate_reach_fields_win():
    doc = json.loads(json.dumps(DOC))
    doc["candidates"][2].update(reachability="guarded", present_guards=["enforceCallingPermission:PERMISSION@3"],
                                call_path=[{"cls": "Foo.Stub", "method": "bar(int)", "file": "x", "line": 3,
                                            "guards": []}])
    rep = reporting.build(doc, labels_doc=LABELS, reach_doc=REACH)
    c = next(c for c in rep["candidates"] if c["id"].endswith(":c"))
    assert c["reachability"] == "guarded" and c["call_path"]
    assert "Stub.bar" in reporting.render_markdown(rep)


def test_candidate_unknown_keeps_unresolved_reason():
    doc = json.loads(json.dumps(DOC))
    doc["candidates"][0].update(reachability="unknown", call_path=[],
                                filters={"reach": {"unresolved": ["외부 콜백: Foo.handleMessage"]}})
    rep = reporting.build(doc, labels_doc=LABELS, reach_doc=REACH)          # REACH 는 a 를 resolved 로 말함
    c = next(c for c in rep["candidates"] if c["id"].endswith(":a"))
    assert c["reachability"] == "unknown" and c["unresolved"] == ["외부 콜백: Foo.handleMessage"]
    assert "외부 콜백: Foo.handleMessage" in reporting.render_markdown(rep)


def test_revision_mismatch_is_reported():
    reach = dict(REACH, summary={"aosp_revision": "99b01a65cc4c104933788b3143285ab6bae65827"})
    assert not reporting.revision_check(DOC, reach)["match"]
    assert reporting.revision_check(DOC, dict(REACH, summary={"aosp_revision": DOC["aosp_revision"]}))["match"]
    rep = reporting.build(DOC, labels_doc=LABELS, reach_doc=reach)
    assert "revision 이 다릅니다" in reporting.render_markdown(rep)


def test_restricted_inapplicable_rule_and_paths():
    doc = json.loads(json.dumps(DOC))
    doc["rules"].append({"cve": "CVE-2024-0002", "rule_id": "r2", "template_id": "api_guard", "validation": "PASS",
                         "files_parsed": 0, "files_in_scope": 9, "candidates": 0})
    c = doc["candidates"][2]
    c["file"] = "services\\x\\Win.java"
    c["reachability"] = "restricted"
    c["filters"] = {"reach": {"entry_restrictions": ["checkCallerIsSystemOrShell:이름근사@3"], "unresolved": []}}
    rep = reporting.build(doc, labels_doc=LABELS, reach_doc=REACH)
    md = reporting.render_markdown(rep)
    assert "적용 불가" in md                                   # 파싱 파일 0 인 규칙
    assert "services/x/Win.java" in md and "\\" not in md.split("## 후보")[1].split("Win.java")[0][-30:]
    assert "진입점의 호출자 제한: checkCallerIsSystemOrShell" in md
    assert rep["summary"]["app_reachable"] == 1                # resolved 1 (restricted·none 제외)
    pub = reporting.render_markdown(reporting.build(doc, labels_doc=LABELS, reach_doc=REACH, public=True))
    assert "checkCallerIsSystemOrShell" not in pub             # 비공개 후보의 제한 근거도 가림


def test_public_masks_fp_if_already_masked(tmp_path: Path):
    """#79 마스킹 후보(<CVE>:masked-N, 위치는 MASK)는 라벨이 fp 로 바뀌어도 가린다 (대시보드 is_private 와 같은 기준, #102)."""
    m = reporting.MASK
    doc = {**DOC, "candidates": DOC["candidates"] + [
        {"id": "CVE-2023-0001:masked-1", "cve_id": "CVE-2023-0001", "rule_id": "CVE-2023-0001-perm_guard",
         "template_id": "perm_guard", "file": m, "cls": m, "method": m, "line": None, "api": m, "receiver": m,
         "snippet": m, "masked": True, "missing_check": {"kind": "guard", "guard_types": ["PERMISSION"]},
         "reason": "missing_guard_before_sink"}]}
    labels = {"labels": {**LABELS["labels"],
                         "CVE-2023-0001:masked-1": {"label": "fp", "fp_reason": "NO_SECURITY_EFFECT", "note": "n"}}}
    rep = reporting.build(doc, labels_doc=labels, reach_doc=REACH, public=True)
    items = {c["id"]: c for c in rep["candidates"]}
    it = items["CVE-2023-0001:masked-1"]
    assert it["masked"] and it["label"] == "fp" and it["file"] == m and it["line"] == m
    assert not items["CVE-2023-0001:b"]["masked"]      # 마스킹 안 된 fp 는 그대로 공개
    md = reporting.render_markdown(rep)
    sec = md.split("CVE-2023-0001 오탐(fp)")
    masked_sec = next(s for s in sec if "`CVE-2023-0001:masked-1`" in s.split("###")[0])
    head = masked_sec.split("###")[0]
    assert f"- 위치: {m}\n" in head and "```java" not in head and ":None" not in head
