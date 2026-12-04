"""Guard 사전 v0.2: API 마다 "어떻게 막는지" (mode·effect·subject) 와, 그것이 패턴에 들어가는지."""

import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")

from aosp1day.analysis import Extractor  # noqa: E402
from aosp1day.analysis.guards import GuardDictionary  # noqa: E402
from aosp1day.analysis.java_ast import parse_methods  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
GD = GuardDictionary.load()


def _calls(name):
    ms = parse_methods(ROOT / "tests" / "fixtures" / "java" / "GuardUse.java")
    return {m.name: [c for c in m.calls() if c.name == name][0] for m in ms if any(c.name == name for c in m.calls())}


def test_every_dictionary_api_has_aosp_declaration():
    """사전의 모든 API 가 AOSP 선언(또는 사전에 적은 추가 선언)에서 동작 방식을 얻는다."""
    data = json.loads((ROOT / "config" / "guard_dictionary.json").read_text(encoding="utf-8"))
    sem = json.loads((ROOT / "config" / "guard_semantics.json").read_text(encoding="utf-8"))
    apis = {a for t in data["types"].values() for a in t["apis"] + t.get("condition_apis", [])}
    hint = ("guard_dictionary.json 과 guard_semantics.json 이 어긋남. 다시 생성: "
            "python scripts/build_guard_semantics.py --aosp-root aosp/frameworks/base --revision <브랜치@커밋>")
    assert "missing" not in sem, hint
    assert apis <= set(sem["apis"]), f"{hint} (빠진 API: {sorted(apis - set(sem['apis']))})"
    assert all(sem["apis"][a]["signatures"] for a in apis), hint
    assert sem["source"]["revision"]


def test_behavior_by_signature():
    enforce = GD.behavior(_calls("enforceCallingPermission")["enforced"])
    assert (enforce["mode"], enforce["effect"]) == ("caller", "throws")
    check = GD.behavior(_calls("checkPermission")["checked"])
    assert (check["mode"], check["effect"]) == ("value_check", "returns_result")
    assert check["subject"] == [1, 2]                                    # pid, uid
    incoming = GD.behavior(_calls("handleIncomingUser")["sanitized"])
    assert (incoming["mode"], incoming["effect"]) == ("sanitizer", "returns_value")
    assert 2 in incoming["subject"]                                      # userId


def test_discarded_check_result_is_not_effective(tmp_path):
    """check* 결과를 버리면 보호가 아니다 (effective=False)."""
    from aosp1day.analysis.extractor import _behavior_fields
    c = _calls("checkCallingPermission")["discarded"]
    assert c.used_as == "statement"
    assert _behavior_fields(c, GD.behavior(c))["effective"] is False
    c = _calls("checkPermission")["checked"]
    f = _behavior_fields(c, GD.behavior(c))
    assert f["effective"] is True and f["subject_args"] == ["pid", "uid"]


@pytest.mark.parametrize("cve,expected", [
    ("CVE-2023-40105", [("enforceCallingPackage", "value_check", "throws", ["agentPackageName", "callingUid"])]),
    ("CVE-2023-40094", [("enforceCallingPermission", "caller", "throws", [])]),
    ("CVE-2024-0037", [("sanitizeSlice", "value_check", "returns_result", ["mInlinePresentation.getSlice()"]),
                       ("sanitizeRemoteView", "sanitizer", "returns_value", ["batchUpdates.getUpdates()"])]),
])
def test_patterns_carry_guard_behavior(cve, expected):
    """대표 CVE 의 Guard 에 동작 방식이 붙는다. 0037 은 결과를 조건문에서 보는 헬퍼와 결과를 쓰는 헬퍼가 갈린다."""
    vp = Extractor().extract(ROOT / "sources" / cve, cve_id=cve)["vuln_pattern"]
    got = sorted((g["api"], g["mode"], g["effect"], g["subject_args"]) for g in vp["guard"]["locations"])
    assert got == sorted(expected)
    assert all(g["effective"] for g in vp["guard"]["locations"])


def test_generator_reads_declarations(tmp_path):
    """build_guard_semantics.py 가 소스 선언의 파라미터 이름·반환 타입으로 mode·effect·subject 를 정한다."""
    import importlib.util
    spec = importlib.util.spec_from_file_location("bgs", ROOT / "scripts" / "build_guard_semantics.py")
    bgs = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(bgs)
    out = tmp_path / "sem.json"
    bgs.main(["--aosp-root", str(ROOT / "tests" / "fixtures" / "semantics"), "--revision", "test", "--out", str(out)])
    apis = json.loads(out.read_text(encoding="utf-8"))["apis"]

    def one(api):
        return apis[api]["signatures"][0]
    assert (one("enforceCallingPermission")["mode"], one("enforceCallingPermission")["effect"]) == ("caller", "throws")
    assert (one("checkCallingPermission")["mode"], one("checkCallingPermission")["effect"]) == ("caller", "returns_result")
    assert one("checkPermission")["subject"] == [1, 2]
    assert one("handleIncomingUser")["mode"] == "sanitizer"


def test_normalized_apis_are_in_dictionary_and_semantics():
    """정규화로 넣은 API 는 사전·동작 방식에 모두 있고, 제외한 API 는 사전에 없다."""
    data = json.loads((ROOT / "config" / "guard_dictionary.json").read_text(encoding="utf-8"))
    sem = json.loads((ROOT / "config" / "guard_semantics.json").read_text(encoding="utf-8"))["apis"]
    norm = data["normalization"]
    for e in norm["added"]:
        assert e["api"] in data["types"][e["type"]][e["as"]], e
        assert sem[e["api"]]["signatures"], e
    listed = {a for t in data["types"].values() for a in t["apis"] + t.get("condition_apis", [])}
    assert not listed & {e["api"] for e in norm["excluded"]}


@pytest.mark.parametrize("api,mode,effect", [
    ("enforceNotIsolatedCaller", "caller", "throws"),       # String caller 는 로그용 이름이라 검사 대상 아님
    ("checkDumpPermission", "caller", "returns_result"),
    ("enforceTaskPermission", "caller", "throws"),
    ("checkCallerIsSameApp", "value_check", "throws"),
])
def test_normalized_api_behavior(api, mode, effect):
    sem = json.loads((ROOT / "config" / "guard_semantics.json").read_text(encoding="utf-8"))["apis"]
    sigs = sem[api]["signatures"]
    assert any(s["mode"] == mode and s["effect"] == effect for s in sigs), sigs
