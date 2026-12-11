"""추출기 테스트: 기준선 2건은 ground_truth.json 과 비교, 나머지 유형은 작은 합성 소스로 확인."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")  # analysis 선택 의존성 (pip install -e ".[analysis]")

from aosp1day.analysis import Extractor

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "sources"   # 기준선 밖 회귀용 발췌본 (CVE-2025-0086)
SOURCES = ROOT / "sources"                            # A 의 전체 전·후 소스 (#44)
TRUTH = {c["patch"]["cve"]: c for c in json.loads((ROOT / "baselines" / "ground_truth.json").read_text(encoding="utf-8"))["cases"]}


@pytest.fixture(scope="module")
def results():
    ex = Extractor()
    return {cve: ex.extract(SOURCES / cve, cve_id=cve) for cve in TRUTH}


def _by_sig(d):
    return {(c["file"], c["signature"]): c for c in d["analysis"]["changes"]}


@pytest.mark.parametrize("cve", sorted(TRUTH))
def test_common_format_matches_ground_truth(results, cve):
    got, want = results[cve], TRUTH[cve]
    assert set(got) >= {"patch", "vuln_pattern", "rule"}
    assert set(got["vuln_pattern"]) == set(want["vuln_pattern"])
    assert got["patch"]["changed_files"] == want["patch"]["changed_files"]
    gv, wv = got["vuln_pattern"], want["vuln_pattern"]
    assert gv["pattern_type"] == wv["pattern_type"]
    assert gv["guard"]["types"] == wv["guard"]["types"]
    assert gv["guard"]["apis"] == wv["guard"]["apis"]
    assert got["analysis"]["suggested_template"] == want["rule"]["template_id"]


@pytest.mark.parametrize("cve", sorted(TRUTH))
def test_changed_methods_match_ground_truth(results, cve):
    got = _by_sig(results[cve])
    want = {(m["file"], m["signature"]): m for m in TRUTH[cve]["manual"]["changed_methods"]}
    assert set(got) == set(want), "변경 메서드 집합이 정답과 다름"
    for k, w in want.items():
        g = got[k]
        assert g["status"] == w["status"], k
        assert g["role"] == w["role"], k
        assert g["pattern_type"] == w["pattern_type"], k
        assert g["before"] == w["before"], k
        assert g["after"] == w["after"], k
        gg = [(x["type"], x["api"], x["line"], x.get("via_helper")) for x in g["added_guards"]]
        ww = [(x["type"], x["api"], x["line"], x.get("via_helper")) for x in w["added_guards"]]
        assert gg == ww, k


@pytest.mark.parametrize("cve", sorted(TRUTH))
def test_sink_matches_ground_truth(results, cve):
    got = {(s["file"], s["method"], s["call"], s["line"]) for s in results[cve]["vuln_pattern"]["sink"]}
    want = {(s["file"], s["method"], s["call"], s["after_line"]) for s in TRUTH[cve]["vuln_pattern"]["sink"]}
    assert got == want


def test_non_method_changes_are_not_methods(results):
    kinds = {(n["file"], n["kind"]) for n in results["CVE-2024-0037"]["analysis"]["non_method_changes"]}
    want = {(n["file"], n["kind"]) for n in TRUTH["CVE-2024-0037"]["manual"]["non_method_changes"]}
    assert want <= kinds


# --- 합성 소스: PRECONDITION_ADDITION / API_REPLACEMENT / OTHER / CALLER_UID --------------------

def _make(tmp_path: Path, before: str, after: str) -> Path:
    for side, body in (("before", before), ("after", after)):
        p = tmp_path / side / "pkg" / "Svc.java"
        p.parent.mkdir(parents=True)
        p.write_text("package pkg;\nclass Svc {\n" + body + "\n}\n", encoding="utf-8")
    return tmp_path


def _one(tmp_path, before, after):
    d = Extractor().extract(_make(tmp_path, before, after), cve_id="T")
    assert len(d["analysis"]["changes"]) == 1
    return d, d["analysis"]["changes"][0]


def test_precondition_addition(tmp_path):
    before = "  void set(PendingIntent pi) {\n    mSession.setMediaButtonReceiver(pi);\n  }"
    after = ("  void set(PendingIntent pi) {\n    if (pi != null && pi.isActivity()) {\n      return;\n    }\n"
             "    mSession.setMediaButtonReceiver(pi);\n  }")
    d, c = _one(tmp_path, before, after)
    vp = d["vuln_pattern"]
    assert c["pattern_type"] == vp["pattern_type"] == "PRECONDITION_ADDITION"
    assert vp["precondition"][0]["text"] == "pi != null && pi.isActivity()"
    assert vp["target_api"][0]["call"] == "setMediaButtonReceiver"
    assert vp["guard"] is None and vp["sink"] is None
    assert d["analysis"]["suggested_template"] == "api_guard"


def test_api_replace(tmp_path):
    before = "  Object[] read(Parcel p) {\n    return p.readParcelableArray(mLoader);\n  }"
    after = "  Object[] read(Parcel p) {\n    return p.readParcelableArray(mLoader, Foo.class);\n  }"
    d, c = _one(tmp_path, before, after)
    vp = d["vuln_pattern"]
    assert c["pattern_type"] == vp["pattern_type"] == "API_REPLACEMENT"
    assert vp["unsafe_api"][0]["argc"] == 1 and vp["safe_api"][0]["argc"] == 2
    assert vp["safe_api"][0]["name"] == "readParcelableArray"
    assert d["analysis"]["suggested_template"] == "api_usage"


def test_unclassifiable_is_other(tmp_path):
    before = "  int f(int x) {\n    return x + 1;\n  }"
    after = "  int f(int x) {\n    return x + 2;\n  }"
    d, c = _one(tmp_path, before, after)
    assert c["pattern_type"] == d["vuln_pattern"]["pattern_type"] == "OTHER"
    assert d["analysis"]["suggested_template"] is None
    assert not c["formatting_only"]


def test_formatting_only_is_flagged(tmp_path):
    before = "  int f(int x,\n      int y) {\n    return x + y;\n  }"
    after = "  int f(\n      int x, int y) {\n    return x + y;\n  }"
    _, c = _one(tmp_path, before, after)
    assert c["pattern_type"] == "OTHER" and c["formatting_only"]


def test_calling_uid_counts_only_in_condition(tmp_path):
    before = "  void f() {\n    int uid = Binder.getCallingUid();\n    doIt(uid);\n  }"
    after = ("  void f() {\n    int uid = Binder.getCallingUid();\n"
             "    if (Binder.getCallingUid() != Process.SYSTEM_UID) {\n      throw new SecurityException();\n    }\n"
             "    doIt(uid);\n  }")
    d, c = _one(tmp_path, before, after)
    assert [g["type"] for g in c["added_guards"]] == ["CALLER_UID"]
    assert d["vuln_pattern"]["pattern_type"] == "GUARD_ADDITION"


def test_identity_only_is_not_a_guard(tmp_path):
    before = "  void f(String p) {\n    mStore.put(p);\n  }"
    after = ("  void f(String p) {\n    final long id = Binder.clearCallingIdentity();\n    try {\n"
             "      mStore.put(p);\n    } finally {\n      Binder.restoreCallingIdentity(id);\n    }\n  }")
    d, c = _one(tmp_path, before, after)
    assert {g["type"] for g in c["added_guards"]} == {"BINDER_IDENTITY"}
    assert c["pattern_type"] != "GUARD_ADDITION"
    assert d["analysis"]["added_guard_types"] == []


def test_text_io_specifies_utf8():
    """Windows 기본 인코딩(cp949)에서도 돌도록, 텍스트 읽기·쓰기는 모두 encoding 을 지정한다."""
    import re
    offenders = []
    for p in list((ROOT / "aosp1day" / "analysis").glob("*.py")) + [Path(__file__)]:
        for i, line in enumerate(p.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r"\.(read_text|write_text)\(", line) and "encoding=" not in line \
                    and "re.search" not in line:
                offenders.append(f"{p.name}:{i}")
    assert offenders == []


# --- #45: 메서드를 이름으로만 구분하던 문제 -----------------------------------

def test_anonymous_class_condition_is_found():
    """CVE-2025-0086: getAuthToken 안 익명 Session.onResult 에 추가된 조기 종료 if.

    같은 파일 뒤쪽(newRequestAccountAccessIntent)에도 익명 클래스 onResult(Bundle) 가 있어,
    예전에는 키가 겹쳐 엉뚱한 메서드끼리 짝지어지고 OTHER 로 분류됐다.
    """
    d = Extractor().extract(FIXTURES / "CVE-2025-0086", cve_id="CVE-2025-0086")
    vp = d["vuln_pattern"]
    assert vp["pattern_type"] == "PRECONDITION_ADDITION"
    (c,) = d["analysis"]["changes"]
    assert c["class"] == "AccountManagerService.getAuthToken.new Session#0"
    assert c["before"] == {"start_line": 3166, "end_line": 3239}
    assert c["after"] == {"start_line": 3166, "end_line": 3245}
    assert [(p["text"], p["line"], p["exit"]) for p in vp["precondition"]] == [("!type.equals(mAccountType)", 3193, "return")]
    assert (vp["target_api"][0]["call"], vp["target_api"][0]["line"]) == ("new Account", 3199)


def test_helper_with_same_name_on_other_object_is_not_followed(tmp_path):
    """CVE-2023-40105 전체 소스: getPackageManagerInternal().getPackageUid(...) 가
    같은 파일 내부 클래스의 getPackageUid 로 잘못 이어지던 문제."""
    before = "  void f(String p) {\n    mStore.put(p);\n  }"
    after = ("  void f(String p) {\n    check(p);\n    mStore.put(p);\n  }\n"
             "  private void check(String p) {\n    if (pm().getPackageUid(p) != 1) { throw new SecurityException(); }\n  }\n"
             "  static class Inner {\n    int getPackageUid(String p) {\n      return mPm.getPackageUid(p);\n    }\n  }")
    d = Extractor().extract(_make(tmp_path, before, after), cve_id="T")
    g = d["vuln_pattern"]["guard"]["locations"][0]
    assert g["via_helper"] == "check → getPackageUid"


def test_helper_overload_with_different_arity_is_not_followed(tmp_path):
    """#35 리뷰(C): 이름이 같아도 인자 수가 다른 오버로드는 따라가지 않는다."""
    before = "  void f(String p) {\n    mStore.put(p);\n  }"
    after = ("  void f(String p) {\n    check(p);\n    mStore.put(p);\n  }\n"
             "  private void check(String p) {\n    log(p);\n  }\n"
             "  private void check(String p, int uid) {\n    enforceCallingPermission(p, null);\n  }")
    d = Extractor().extract(_make(tmp_path, before, after), cve_id="T")
    (f,) = [c for c in d["analysis"]["changes"] if c["signature"] == "f(String)"]
    assert f["added_guards"] == []          # check(p) 는 1인자 버전(log) 이므로 Guard 아님
    assert d["vuln_pattern"]["pattern_type"] != "GUARD_ADDITION"


# --- #46·#47: 전체 소스·인벤토리 기준 -----------------------------------------

READY = ["CVE-2023-40105", "CVE-2024-0037", "CVE-2023-40111", "CVE-2023-40109", "CVE-2023-40094"]
EXPECTED_TYPE = {"CVE-2023-40105": "GUARD_ADDITION", "CVE-2024-0037": "GUARD_ADDITION",
                 "CVE-2023-40094": "GUARD_ADDITION", "CVE-2023-40111": "PRECONDITION_ADDITION",
                 "CVE-2023-40109": "API_REPLACEMENT"}


@pytest.mark.parametrize("cve", READY)
def test_ready_cases_match_inventory(cve):
    """READY 5건: patch 정보는 source.json·인벤토리에서 채우고, 유형은 A 수동 분류와 같다."""
    inv = {c["patch"]["cve"]: c for c in json.loads((ROOT / "dataset" / "cve_inventory.json").read_text(encoding="utf-8"))["cases"]}
    meta = json.loads((SOURCES / cve / "source.json").read_text(encoding="utf-8"))
    d = Extractor().extract(SOURCES / cve, cve_id=cve)
    assert d["patch"]["commit"] == meta["commit"]
    assert d["patch"]["parent_commit"] == meta["parent_commit"]
    assert d["patch"]["repository"] == meta["repository"]
    assert d["patch"]["support_status"] == "READY"
    assert d["vuln_pattern"]["pattern_type"] == EXPECTED_TYPE[cve] == inv[cve]["pattern_type"]


def test_source_cve_mismatch_is_rejected():
    with pytest.raises(ValueError, match="SOURCE_CVE_MISMATCH"):
        Extractor().extract(SOURCES / "CVE-2023-40105", cve_id="CVE-2024-0037")


def test_structured_receiver_and_args():
    """C 템플릿이 snippet 문자열을 다시 파싱하지 않도록 receiver·args 를 구조화해서 넘긴다 (#49 리뷰)."""
    vp = Extractor().extract(SOURCES / "CVE-2023-40105", cve_id="CVE-2023-40105")["vuln_pattern"]
    g = vp["guard"]["locations"][0]
    assert (g["receiver"], g["args"]) == ("", ["agentPackageName", "callingUid"])
    s = vp["sink"][0]
    assert (s["receiver"], s["args"]) == ("bm", ["userId", "agentPackageName", "agent"])
    vp = Extractor().extract(SOURCES / "CVE-2023-40109", cve_id="CVE-2023-40109")["vuln_pattern"]
    assert len(vp["unsafe_api"][0]["args"]) == vp["unsafe_api"][0]["argc"]
    assert len(vp["safe_api"][0]["args"]) == vp["safe_api"][0]["argc"]


def test_call_shape_with_declarations():
    """오버로드 선언을 찾으면 target 이 고른 오버로드(params)와 가변 인자 여부를 남긴다."""
    ex = Extractor(decl_roots=[ROOT / "tests" / "fixtures" / "decls"])
    t = ex.extract(SOURCES / "CVE-2023-40111", cve_id="CVE-2023-40111")["vuln_pattern"]["target_api"][0]
    assert t["receiver_type"] == "MediaButtonReceiverHolder"
    assert t["arg_types"] == ["int", "PendingIntent", "String"]
    assert sorted(t["overloads"]) == [["int", "ComponentName"], ["int", "PendingIntent", "String"]]
    assert t["overloads_from"].startswith("decl_root:services/core/")
    assert t["params"] == ["int", "PendingIntent", "String"] and t["varargs"] is False


def test_call_shape_without_declarations():
    """선언을 못 찾으면 overloads·params·varargs 는 null (C 는 인자 수로만 비교)."""
    t = Extractor().extract(SOURCES / "CVE-2023-40111", cve_id="CVE-2023-40111")["vuln_pattern"]["target_api"][0]
    assert t["arg_types"] == ["int", "PendingIntent", "String"]
    assert t["overloads"] is None and t["params"] is None and t["varargs"] is None


# --- #41 사전 조건 보강: 검증 API·검증 헬퍼·if 로 감싸기 ---------------------------

def test_precondition_by_assert_api(tmp_path):
    before = "void f(String p) {\n  store(p);\n}"
    after = "void f(String p) {\n  Preconditions.checkArgument(p.length() <= 10, \"long\");\n  store(p);\n}"
    d, c = _one(tmp_path, before, after)
    assert c["pattern_type"] == "PRECONDITION_ADDITION"
    assert c["precondition_calls"][0]["why"].startswith("검증 API")
    assert d["vuln_pattern"]["precondition"][0]["exit"] == "throw"


def test_precondition_by_throwing_helper(tmp_path):
    before = "String p; void f() {\n  store(p);\n}"
    after = ("String p; void f() {\n  enforceValid();\n  store(p);\n}"
             "\nprivate void enforceValid() {\n  if (p == null) {\n    throw new IllegalArgumentException();\n  }\n}")
    d = Extractor().extract(_make(tmp_path, before, after), cve_id="T")
    c = next(x for x in d["analysis"]["changes"] if x["method"] == "f")
    assert c["pattern_type"] == d["vuln_pattern"]["pattern_type"] == "PRECONDITION_ADDITION"
    assert "검증 헬퍼" in c["precondition_calls"][0]["why"]


def test_helper_that_only_returns_is_not_precondition(tmp_path):
    before = "boolean b; void f() { store(); }"
    after = ("boolean b; void f() { cleanup(); store(); }"
             " private void cleanup() { if (b) { return; } reset(); }")
    _, c = _one(tmp_path, before, after)
    assert c["pattern_type"] == "OTHER"


def test_wrapping_existing_call_is_not_precondition(tmp_path):
    # hold-out 2 에서 리팩터링을 잘못 잡아 뺀 규칙 (#72): 기존 호출을 새 if 로 감싼 것만으로는 사전 조건 아님
    before = "void f() {\n  setAlways(null);\n}"
    after = "void f() {\n  if (!isSafeMode()) {\n    setAlways(null);\n  }\n}"
    _, c = _one(tmp_path, before, after)
    assert c["pattern_type"] == "OTHER"


def test_custom_check_state_is_not_assert_api(tmp_path):
    # 이름만 같은 사용자 정의 checkState() 는 검증 API 가 아님 (#72 리뷰 1)
    before = "void f(Foo o) {\n  o.run();\n}"
    after = "void f(Foo o) {\n  o.checkState();\n  o.run();\n}"
    _, c = _one(tmp_path, before, after)
    assert c["pattern_type"] == "OTHER"


def test_assert_after_target_is_not_precondition(tmp_path):
    # 이미 실행된 동작 뒤에 추가한 검증은 사전 조건이 아님 (#72 리뷰 2)
    before = "void f(String p) {\n  store(p);\n}"
    after = "void f(String p) {\n  store(p);\n  Preconditions.checkArgument(p != null);\n}"
    _, c = _one(tmp_path, before, after)
    assert c["pattern_type"] == "OTHER"
