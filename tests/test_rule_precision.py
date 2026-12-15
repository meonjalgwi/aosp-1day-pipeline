"""규칙 정밀도 조건: receiver 타입, 오버로드(perm_guard 타깃 밖), super 부모 타입, 값 출처."""

from __future__ import annotations

import json
from pathlib import Path

from aosp1day.ruleengine.validator import validate_cve


def _write_json(path: Path, value: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _sources(tmp_path: Path, before: str, after: str) -> Path:
    root = tmp_path / "sources" / "CVE-TEST"
    for side, text in (("before", before), ("after", after)):
        p = root / side / "Example.java"
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
    _write_json(root / "source.json", {
        "cve": "CVE-TEST",
        "changed_files": [{"path": "Example.java", "before": "before/Example.java", "after": "after/Example.java"}],
    })
    return root


def _perm(sink: dict, method: str) -> dict:
    return {
        "patch": {"cve": "CVE-TEST"},
        "vuln_pattern": {
            "pattern_type": "GUARD_ADDITION",
            "guard": {"apis": ["checkPackage"], "locations": [
                {"file": "Example.java", "method": method, "api": "checkPackage", "snippet": "checkPackage()"}]},
            "sink": [{"file": "Example.java", "method": method, **sink}],
        },
        "analysis": {"suggested_template": "perm_guard"},
    }


def _other_methods(result) -> set[str]:
    return {h.method.split("(")[0] for h in result.after.hits if not h.target_id}


def test_perm_guard_filters_other_receiver_type_and_overload(tmp_path: Path) -> None:
    common = """
        void renamed(int uid) { Ops o2 = mOps; o2.get(uid); }
        void calendar(int uid) { Calendar c = now(); c.get(uid); }
        void overload(int uid) { Ops o3 = mOps; o3.get(uid, 1); }
        void unknown(int uid) { lookup().get(uid); }
    """
    src = _sources(
        tmp_path,
        "class Example { Ops mOps; void run(int uid) { Ops ops = mOps; ops.get(uid); }" + common + "}",
        "class Example { Ops mOps; void run(int uid) { checkPackage(uid); Ops ops = mOps; ops.get(uid); }" + common + "}",
    )
    pattern = _write_json(tmp_path / "p.json", _perm(
        {"call": "get", "receiver": "ops", "receiver_type": "Ops", "snippet": "ops.get(uid)"}, "run(int)"))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=src, output_root=tmp_path / "out")
    assert result.before.target_hits == 1 and result.after.target_hits == 0
    # 이름을 바꾼 같은 타입은 잡고, 다른 타입(Calendar)·다른 오버로드(2인자)는 거른다. 타입을 모르면 남긴다.
    assert _other_methods(result) == {"renamed", "unknown"}


def test_super_call_uses_parent_class(tmp_path: Path) -> None:
    others = """
    class Same extends Base { void start(Bundle b) { super.onCreate(b); } }
    class Different extends Activity { void start(Bundle b) { super.onCreate(b); } }
    """
    src = _sources(
        tmp_path,
        "class Example extends Base { void onCreate(Bundle b) { super.onCreate(b); } }" + others,
        "class Example extends Base { void onCreate(Bundle b) { checkPackage(b); super.onCreate(b); } }" + others,
    )
    pattern = _write_json(tmp_path / "p.json", _perm(
        {"call": "onCreate", "receiver": "super", "snippet": "super.onCreate(b)"}, "onCreate(Bundle)"))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=src, output_root=tmp_path / "out")
    assert result.before.target_hits == 1 and result.after.target_hits == 0
    classes = {h.cls for h in result.after.hits if not h.target_id}
    assert classes == {"Same"}


def test_input_origin_condition(tmp_path: Path) -> None:
    others = """
        void constant() { privilegedAction("fixed"); }
        void viaLocal(String name) { String p = name; privilegedAction(p); }
        void viaCaller() { int u = Binder.getCallingUid(); privilegedAction(u); }
    """
    src = _sources(
        tmp_path,
        "class Example { void run(String packageName) { privilegedAction(packageName); }" + others + "}",
        "class Example { void run(String packageName) { checkPackage(packageName); privilegedAction(packageName); }"
        + others + "}",
    )
    pattern = _write_json(tmp_path / "p.json", _perm(
        {"call": "privilegedAction", "snippet": "privilegedAction(packageName)"}, "run(String)"))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=src, output_root=tmp_path / "out")
    assert result.before.target_hits == 1 and result.after.target_hits == 0
    # 원본은 파라미터가 sink 에 닿는 모양 → 상수만 넘기는 호출은 거른다
    assert _other_methods(result) == {"viaLocal", "viaCaller"}


def test_type_family_keeps_service_layers() -> None:
    from aosp1day.ruleengine.matcher import _type_family
    assert _type_family("IBackupManager") == _type_family("BackupManagerInternal")
    assert _type_family("IActivityManager") == _type_family("ActivityManagerService")
    assert _type_family("Ops") != _type_family("Calendar")
    assert _type_family("IContentProvider") != _type_family("ContentProviderClient")


def test_generic_container_receiver_also_needs_name(tmp_path: Path) -> None:
    common = """
        void same(Intent i) { ArrayList<Intent> intentsList = make(); intentsList.add(i); }
        void other(String n) { ArrayList<String> names = make(); names.add(n); }
    """
    src = _sources(
        tmp_path,
        "class Example { void run(Intent i) { ArrayList<Intent> intentsList = make(); intentsList.add(i); }" + common + "}",
        "class Example { void run(Intent i) { ArrayList<Intent> intentsList = make();\n if (!ok(i)) return;\n intentsList.add(i); }"
        + common + "}",
    )
    pattern = _write_json(tmp_path / "p.json", {
        "patch": {"cve": "CVE-TEST"},
        "vuln_pattern": {
            "pattern_type": "PRECONDITION_ADDITION",
            "precondition": [{"file": "Example.java", "method": "run(Intent)", "text": "!ok(i)"}],
            "target_api": [{"file": "Example.java", "method": "run(Intent)", "call": "add", "receiver": "intentsList",
                            "receiver_type": "ArrayList", "snippet": "intentsList.add(i)"}],
        },
        "analysis": {"suggested_template": "api_guard"},
    })
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=src, output_root=tmp_path / "out")
    assert result.before.target_hits == 1 and result.after.target_hits == 0
    assert _other_methods(result) == {"same"}


def test_context_receiver_is_not_informative() -> None:
    from aosp1day.ruleengine.matcher import _GENERIC_CONTAINERS
    assert "Context" in _GENERIC_CONTAINERS


def test_generated_enforce_permission_counts_as_guard(tmp_path: Path) -> None:
    others = "    void annotated(String p) { annotated_enforcePermission(); privilegedAction(p); }\n    void wrongName(String p) { other_enforcePermission(); privilegedAction(p); }\n"
    src = _sources(
        tmp_path,
        "class Example { void run(String packageName) { privilegedAction(packageName); }\n" + others + "}",
        "class Example { void run(String packageName) { checkPackage(packageName); privilegedAction(packageName); }\n"
        + others + "}",
    )
    pattern = _write_json(tmp_path / "p.json", _perm(
        {"call": "privilegedAction", "snippet": "privilegedAction(packageName)"}, "run(String)"))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=src, output_root=tmp_path / "out")
    assert result.before.target_hits == 1 and result.after.target_hits == 0
    assert _other_methods(result) == {"wrongName"}


def test_guard_wrapper_in_same_file(tmp_path: Path) -> None:
    others = ("    void wrapped(String p) { enforceAccess(p);\n privilegedAction(p); }\n"
              "    void enforceAccess(String p) { checkPackage(p); }\n"
              "    void notWrapped(String p) { log(p);\n privilegedAction(p); }\n")
    src = _sources(
        tmp_path,
        "class Example { void run(String packageName) { privilegedAction(packageName); }\n" + others + "}",
        "class Example { void run(String packageName) { checkPackage(packageName); privilegedAction(packageName); }\n"
        + others + "}",
    )
    pattern = _write_json(tmp_path / "p.json", _perm(
        {"call": "privilegedAction", "snippet": "privilegedAction(packageName)"}, "run(String)"))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=src, output_root=tmp_path / "out")
    assert result.before.target_hits == 1 and result.after.target_hits == 0
    assert _other_methods(result) == {"notWrapped"}


def test_untyped_parcel_family_only_in_parcel_readers() -> None:
    from aosp1day.ruleengine.spec import ApiShape
    from aosp1day.ruleengine.templates import _untyped_family
    fam = _untyped_family([ApiShape("readParcelableArray", 1, receiver_type="Parcel")])
    names = {a.name for a in fam}
    assert names == {"readParcelable", "readParcelableList", "readParcelableCreator"}
    assert all(a.context == "parcel_reader" for a in fam)
    assert _untyped_family([ApiShape("readParcelableArray", 2, receiver_type="Parcel")]) == []
