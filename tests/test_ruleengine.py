from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")  # analysis 선택 의존성 (pip install -e ".[analysis]")

from aosp1day.analysis import extract_to_file
from aosp1day.cli import main as cli_main
from aosp1day.ruleengine import validate_cve


ROOT = Path(__file__).resolve().parents[1]


def _write_json(path: Path, value: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2), encoding="utf-8")
    return path


def _perm_pattern(cve: str = "CVE-TEST") -> dict:
    return {
        "patch": {"cve": cve},
        "vuln_pattern": {
            "pattern_type": "GUARD_ADDITION",
            "guard": {
                "apis": ["checkPackage"],
                "locations": [
                    {
                        "file": "Example.java",
                        "method": "run(String)",
                        "api": "checkPackage",
                        "snippet": "checkPackage(packageName)",
                    }
                ],
            },
            "sink": [
                {
                    "file": "Example.java",
                    "method": "run(String)",
                    "call": "privilegedAction",
                    "snippet": "privilegedAction(packageName)",
                }
            ],
        },
        "analysis": {"suggested_template": "perm_guard"},
    }


def _api_guard_pattern(cve: str = "CVE-TEST") -> dict:
    return {
        "patch": {"cve": cve},
        "vuln_pattern": {
            "pattern_type": "PRECONDITION_ADDITION",
            "precondition": [
                {
                    "file": "Example.java",
                    "method": "run(PendingIntent)",
                    "text": "pi != null && pi.isActivity()",
                }
            ],
            "target_api": [
                {
                    "file": "Example.java",
                    "method": "run(PendingIntent)",
                    "call": "create",
                    "snippet": "Holder.create(userId, pi, packageName)",
                }
            ],
        },
        "analysis": {"suggested_template": "api_guard"},
    }


def _write_source_case(tmp_path: Path, before: str, after: str) -> Path:
    root = tmp_path / "sources" / "CVE-TEST"
    before_path = root / "before" / "Example.java"
    after_path = root / "after" / "Example.java"
    before_path.parent.mkdir(parents=True, exist_ok=True)
    after_path.parent.mkdir(parents=True, exist_ok=True)
    before_path.write_text(before, encoding="utf-8")
    after_path.write_text(after, encoding="utf-8")
    _write_json(
        root / "source.json",
        {
            "cve": "CVE-TEST",
            "changed_files": [
                {
                    "path": "Example.java",
                    "before": "before/Example.java",
                    "after": "after/Example.java",
                }
            ],
        },
    )
    return root


def test_perm_guard_differential_pass(tmp_path: Path) -> None:
    sources = _write_source_case(
        tmp_path,
        "class Example { void run(String packageName) { privilegedAction(packageName); } }",
        "class Example { void run(String packageName) { checkPackage(packageName); privilegedAction(packageName); } }",
    )
    pattern = _write_json(tmp_path / "pattern.json", _perm_pattern())
    result = validate_cve(
        "CVE-TEST",
        pattern_path=pattern,
        sources_root=sources,
        output_root=tmp_path / "output",
    )
    assert (result.status, result.reason) == ("PASS", "")
    assert result.before.target_hits == 1
    assert result.after.target_hits == 0


def test_warn_when_patched_file_has_too_many_other_hits(tmp_path: Path) -> None:
    sources = _write_source_case(
        tmp_path,
        "class Example { void run(String packageName) { privilegedAction(packageName); } }",
        """
        class Example {
            void run(String packageName) {
                checkPackage(packageName);
                privilegedAction(packageName);
            }
            void another(String packageName) {
                privilegedAction(packageName);
            }
        }
        """,
    )
    pattern = _write_json(tmp_path / "pattern.json", _perm_pattern())
    result = validate_cve(
        "CVE-TEST",
        pattern_path=pattern,
        sources_root=sources,
        output_root=tmp_path / "output",
        max_other_hits=0,
    )
    assert (result.status, result.reason) == ("WARN", "OVERMATCH")
    assert result.after.other_hits == 1


def test_api_guard_ignores_different_overload_shape(tmp_path: Path) -> None:
    sources = _write_source_case(
        tmp_path,
        """
        class Example {
            void run(PendingIntent pi) {
                Holder.create(userId, pi, packageName);
            }
            void another(ComponentName receiver) {
                Holder.create(userId, receiver);
            }
        }
        """,
        """
        class Example {
            void run(PendingIntent pi) {
                if (pi != null && pi.isActivity()) { return; }
                Holder.create(userId, pi, packageName);
            }
            void another(ComponentName receiver) {
                Holder.create(userId, receiver);
            }
        }
        """,
    )
    pattern = _write_json(tmp_path / "pattern.json", _api_guard_pattern())
    result = validate_cve(
        "CVE-TEST",
        pattern_path=pattern,
        sources_root=sources,
        output_root=tmp_path / "output",
        max_other_hits=0,
    )
    assert (result.status, result.reason) == ("PASS", "")
    assert result.before.target_hits == 1
    assert result.before.other_hits == 0
    assert result.after.target_hits == 0
    assert result.after.other_hits == 0


def test_api_guard_keeps_same_call_shape_as_candidate(tmp_path: Path) -> None:
    sources = _write_source_case(
        tmp_path,
        """
        class Example {
            void run(PendingIntent pi) {
                Holder.create(userId, pi, packageName);
            }
            void another(PendingIntent pi) {
                Holder.create(userId, pi, packageName);
            }
        }
        """,
        """
        class Example {
            void run(PendingIntent pi) {
                if (pi != null && pi.isActivity()) { return; }
                Holder.create(userId, pi, packageName);
            }
            void another(PendingIntent pi) {
                Holder.create(userId, pi, packageName);
            }
        }
        """,
    )
    pattern = _write_json(tmp_path / "pattern.json", _api_guard_pattern())
    result = validate_cve(
        "CVE-TEST",
        pattern_path=pattern,
        sources_root=sources,
        output_root=tmp_path / "output",
        max_other_hits=0,
    )
    assert (result.status, result.reason) == ("WARN", "OVERMATCH")
    assert result.before.target_hits == 1
    assert result.before.other_hits == 1
    assert result.after.target_hits == 0
    assert result.after.other_hits == 1


def test_fail_when_before_target_is_not_detected(tmp_path: Path) -> None:
    guarded = "class Example { void run(String packageName) { checkPackage(packageName); privilegedAction(packageName); } }"
    sources = _write_source_case(tmp_path, guarded, guarded)
    pattern = _write_json(tmp_path / "pattern.json", _perm_pattern())
    result = validate_cve(
        "CVE-TEST",
        pattern_path=pattern,
        sources_root=sources,
        output_root=tmp_path / "output",
    )
    assert result.status == "FAIL"
    assert result.reason == "BEFORE_MISS:target-1"


def test_fail_when_after_target_still_matches(tmp_path: Path) -> None:
    vulnerable = "class Example { void run(String packageName) { privilegedAction(packageName); } }"
    sources = _write_source_case(tmp_path, vulnerable, vulnerable)
    pattern = _write_json(tmp_path / "pattern.json", _perm_pattern())
    result = validate_cve(
        "CVE-TEST",
        pattern_path=pattern,
        sources_root=sources,
        output_root=tmp_path / "output",
    )
    assert (result.status, result.reason) == ("FAIL", "AFTER_HIT")


def test_cli_explains_source_hash_mismatch(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    vulnerable = "class Example { void run(String packageName) { privilegedAction(packageName); } }"
    patched = "class Example { void run(String packageName) { checkPackage(packageName); privilegedAction(packageName); } }"
    sources = _write_source_case(tmp_path, vulnerable, patched)
    manifest_path = sources / "source.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["changed_files"][0]["before_sha256"] = "0" * 64
    _write_json(manifest_path, manifest)
    pattern = _write_json(tmp_path / "pattern.json", _perm_pattern())

    return_code = cli_main(
        [
            "validate-rule",
            "CVE-TEST",
            "--pattern",
            str(pattern),
            "--sources",
            str(sources),
            "--output-root",
            str(tmp_path / "output"),
        ]
    )
    captured = capsys.readouterr()
    assert return_code == 2
    assert "SOURCE_HASH_MISMATCH" in captured.err
    assert "sources/verify_sources.py" in captured.err
    assert "sources/README.md" in captured.err


@pytest.mark.parametrize(
    ("cve", "template"),
    [
        ("CVE-2023-40105", "perm_guard"),
        ("CVE-2023-40094", "perm_guard"),
        ("CVE-2023-40111", "api_guard"),
        ("CVE-2023-40109", "api_usage"),
        ("CVE-2024-0037", "perm_guard"),
    ],
)
def test_ready_cves_pass_differential_validation(
    tmp_path: Path, cve: str, template: str
) -> None:
    sources = ROOT / "sources" / cve
    committed = ROOT / "patterns" / f"{cve}.json"
    if committed.is_file():
        pattern = committed
    else:
        pattern = tmp_path / f"{cve}.json"
        extract_to_file(sources, pattern, cve_id=cve)

    result = validate_cve(
        cve,
        pattern_path=pattern,
        sources_root=sources,
        output_root=tmp_path / "output",
    )
    assert result.template_id == template
    assert result.status == "PASS"
    assert set(result.before.matched_target_ids) == set(result.expected_target_ids)
    assert result.after.target_hits == 0
    assert result.repository == "platform/frameworks/base"
    assert result.commit
    assert result.parent_commit
    assert all(hit.snippet for hit in result.before.hits)
    output_pattern = json.loads(
        Path(result.pattern_output_file).read_text(encoding="utf-8")
    )
    assert output_pattern["rule"]["template_id"] == template
    assert output_pattern["rule"]["validation_status"] == "PASS"

    if cve == "CVE-2023-40094":
        assert "core/java/android/app/IActivityTaskManager.aidl" in result.skipped_files
        assert result.after.other_hits == 0
    if cve == "CVE-2023-40111":
        assert all(hit.receiver != "Pair" for hit in result.before.hits)
        assert result.after.other_hits == 0


def test_baseline_detection_locations_match_ground_truth(tmp_path: Path) -> None:
    truth = json.loads(
        (ROOT / "baselines" / "ground_truth.json").read_text(encoding="utf-8")
    )
    for case in truth["cases"]:
        cve = case["patch"]["cve"]
        pattern = ROOT / "patterns" / f"{cve}.json"
        result = validate_cve(
            cve,
            pattern_path=pattern,
            sources_root=ROOT / "sources" / cve,
            output_root=tmp_path / "output",
        )
        expected_before = {
            (entry["file"], entry["method"], entry["sink_line"])
            for entry in case["manual"]["detection_locations"]["before_hits"]
        }
        actual_before = {
            (hit.file, hit.method, hit.line)
            for hit in result.before.hits
            if hit.target_id
        }
        assert actual_before == expected_before
        assert result.after.target_hits == 0


# --- #55 리뷰: 같은 인자 수 다른 타입 오버로드, 가변 인자, 제네릭 쉼표 -----------------

_OVERLOAD_BEFORE = """
class Example {
    void run(PendingIntent pi) {
        Holder.create(userId, pi, packageName);
    }
    void another(ComponentName receiver) {
        Holder.create(userId, receiver, packageName);
    }
}
"""
_OVERLOAD_AFTER = """
class Example {
    void run(PendingIntent pi) {
        if (pi != null && pi.isActivity()) { return; }
        Holder.create(userId, pi, packageName);
    }
    void another(ComponentName receiver) {
        Holder.create(userId, receiver, packageName);
    }
}
"""


def _with_shape(pattern: dict, **shape) -> dict:
    pattern["vuln_pattern"]["target_api"][0].update(shape)
    return pattern


def test_api_guard_ignores_same_arity_overload_with_other_type(tmp_path: Path) -> None:
    """인자 수가 같아도 M2 가 찾은 오버로드(PendingIntent)와 다른 오버로드(ComponentName)는 제외."""
    sources = _write_source_case(tmp_path, _OVERLOAD_BEFORE, _OVERLOAD_AFTER)
    pattern = _write_json(tmp_path / "pattern.json", _with_shape(
        _api_guard_pattern(),
        args=["userId", "pi", "packageName"], arg_types=["", "PendingIntent", ""],
        overloads=[["int", "PendingIntent", "String"], ["int", "ComponentName", "String"]],
        params=["int", "PendingIntent", "String"],
    ))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=sources,
                          output_root=tmp_path / "output", max_other_hits=0)
    assert (result.status, result.after.other_hits) == ("PASS", 0)


def test_api_guard_same_arity_without_declarations_uses_arg_types(tmp_path: Path) -> None:
    """선언을 모르면 서로 다른 참조 타입은 상속 관계를 몰라 후보로 남긴다 (놓치지 않는 쪽)."""
    sources = _write_source_case(tmp_path, _OVERLOAD_BEFORE, _OVERLOAD_AFTER)
    pattern = _write_json(tmp_path / "pattern.json", _with_shape(
        _api_guard_pattern(), args=["userId", "pi", "packageName"], arg_types=["", "PendingIntent", ""],
    ))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=sources,
                          output_root=tmp_path / "output", max_other_hits=0)
    assert (result.status, result.after.other_hits) == ("WARN", 1)


def test_api_usage_varargs_matches_other_arg_counts(tmp_path: Path) -> None:
    """가변 인자 API 는 인자 수가 달라도 같은 오버로드로 본다."""
    sources = _write_source_case(
        tmp_path,
        """
        class Example {
            void run(String a) { Unsafe.load(a, "x"); }
            void other(String a) { Unsafe.load(a, "x", "y", "z"); }
        }
        """,
        """
        class Example {
            void run(String a) { Unsafe.load(a); }
            void other(String a) { Unsafe.load(a, "x", "y", "z"); }
        }
        """,
    )
    pattern = _write_json(tmp_path / "pattern.json", {
        "patch": {"cve": "CVE-TEST"},
        "vuln_pattern": {
            "pattern_type": "API_REPLACEMENT",
            "unsafe_api": [{"file": "Example.java", "method": "run(String)", "name": "load", "argc": 2,
                            "snippet": 'Unsafe.load(a, "x")', "arg_types": ["String", "String"],
                            "overloads": [["String", "String..."], ["String"]],
                            "params": ["String", "String..."]}],
            "safe_api": [{"file": "Example.java", "method": "run(String)", "name": "load", "argc": 1,
                          "snippet": "Unsafe.load(a)", "arg_types": ["String"],
                          "overloads": [["String", "String..."], ["String"]], "params": ["String"]}],
        },
        "analysis": {"suggested_template": "api_usage"},
    })
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=sources,
                          output_root=tmp_path / "output", max_other_hits=0)
    assert result.before.target_hits == 1
    assert result.after.target_hits == 0
    assert result.after.other_hits == 1      # 4인자 호출도 가변 인자 오버로드라 후보


def test_argument_count_fallback_handles_generics() -> None:
    from aosp1day.ruleengine.templates import _argument_count
    assert _argument_count("Holder.create(a, new Pair<A, B>(x, y))", "create") == 2
    assert _argument_count('Holder.create(a, "x,y")', "create") == 2


def test_api_guard_uses_class_hierarchy_without_declarations(tmp_path: Path) -> None:
    """오버로드 선언이 없어도, 상속 지도로 서로 무관한 타입임이 확인되면 제외한다."""
    sources = _write_source_case(tmp_path, _OVERLOAD_BEFORE, _OVERLOAD_AFTER)
    decls = tmp_path / "decls"
    decls.mkdir()
    (decls / "PendingIntent.java").write_text("public final class PendingIntent implements Parcelable {}\n",
                                              encoding="utf-8")
    (decls / "ComponentName.java").write_text("public final class ComponentName implements Parcelable {}\n",
                                              encoding="utf-8")
    (decls / "Parcelable.java").write_text("public interface Parcelable {}\n", encoding="utf-8")
    pattern = _write_json(tmp_path / "pattern.json", _with_shape(
        _api_guard_pattern(), args=["userId", "pi", "packageName"], arg_types=["", "PendingIntent", ""],
    ))
    result = validate_cve("CVE-TEST", pattern_path=pattern, sources_root=sources,
                          output_root=tmp_path / "output", max_other_hits=0, decl_roots=[decls])
    assert (result.status, result.after.other_hits) == ("PASS", 0)


def test_argument_count_picks_call_with_same_receiver() -> None:
    """#61 리뷰 1: 같은 이름·다른 receiver 호출이 섞여 있으면 receiver 가 같은 호출의 인자 수를 쓴다."""
    from aosp1day.ruleengine.templates import _argument_count
    snippet = "Helper.create(x, y) + Holder.create(a, b, c)"
    assert _argument_count(snippet, "create", "Holder") == 3
    assert _argument_count(snippet, "create", "Helper") == 2
    # receiver 로 못 좁히고 인자 수가 갈리면 추측하지 않음
    assert _argument_count(snippet, "create") is None
