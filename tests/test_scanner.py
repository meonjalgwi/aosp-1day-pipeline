"""M6 제한 경로 스캔: PASS 규칙만 스캔하고, 후보·제외 사유·revision 을 candidates.json 에 남긴다."""

from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")

from aosp1day.ruleengine import scanner  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]

VARIANT = """
class UsbThing {
    static UsbThing fromParcel(Parcel in) {
        Parcelable[] a = in.readParcelableArray(UsbEndpoint.class.getClassLoader());
        return null;
    }
}
"""
SAFE = """
class UsbOther {
    static UsbOther fromParcel(Parcel in) {
        UsbEndpoint[] a = in.readParcelableArray(UsbEndpoint.class.getClassLoader(), UsbEndpoint.class);
        return null;
    }
}
"""


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "aosp"
    for rel, body in [("core/java/android/demo/UsbThing.java", VARIANT),
                      ("core/java/android/demo/UsbOther.java", SAFE),
                      ("core/tests/demo/UsbTestOnly.java", VARIANT),          # 테스트 코드는 제외
                      ("services/core/java/com/android/server/Empty.java", "class Empty {}")]:
        f = root / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text(body, encoding="utf-8")
    return root


def test_scan_finds_variant_and_records_exclusions(tmp_path):
    root = _tree(tmp_path)
    paths = {"api_usage": ["core/**/*.java"], "perm_guard": ["services/**/*.java"],
             "api_guard": ["services/**/*.java"]}
    inventory = {"CVE-2023-40109": {"support_status": "READY"},
                 "CVE-2023-40105": {"support_status": "READY"},
                 "CVE-2024-31318": {"support_status": "NEEDS_WORK", "exclude_reason": "override replacement"},
                 "CVE-2099-0001": {"support_status": "READY"}}
    result = scanner.scan(
        ["CVE-2023-40109", "CVE-2023-40105", "CVE-2024-31318", "CVE-2099-0001"],
        aosp_root=root, paths_for=lambda t: paths.get(t, paths["perm_guard"]), expected_revision="",
        patterns_dir=ROOT / "patterns", sources_dir=ROOT / "sources", output_root=tmp_path / "out",
        max_other_hits=0, inventory=inventory)

    # api_usage: 1인자 readParcelableArray 만 후보, 2인자(safe)·테스트 코드는 제외
    got = [(c.cve_id, c.file, c.api) for c in result.candidates]
    assert got == [("CVE-2023-40109", "core/java/android/demo/UsbThing.java", "readParcelableArray")]
    c = result.candidates[0]
    assert c.review_status == "unreviewed" and c.missing_check["kind"] == "safe_api"
    assert c.cls == "UsbThing" and c.line == 4

    # 통과한 규칙 2개, 제외 사유 기록
    assert {r["cve"]: r["validation"] for r in result.rules} == {"CVE-2023-40109": "PASS", "CVE-2023-40105": "PASS"}
    excluded = {e["cve"]: e["reason"] for e in result.excluded}
    assert excluded == {"CVE-2024-31318": "NOT_READY:NEEDS_WORK", "CVE-2099-0001": "NO_PATTERN"}

    # 이름 필터: 본문에 Sink 이름이 없는 파일은 파싱하지 않음
    r40105 = next(r for r in result.rules if r["cve"] == "CVE-2023-40105")
    assert r40105["files_in_scope"] == 1 and r40105["files_parsed"] == 0

    out = scanner.write(result, tmp_path / "candidates.json")
    assert out.is_file() and result.revision_matches is False


def test_nested_if_else_exit_counts_as_early_exit(tmp_path):
    """then 블록이 if/else 이고 두 갈래가 모두 종료하면 조기 종료 (최신 AOSP 의 CVE-2023-40111 수정 형태)."""
    from aosp1day.analysis.java_ast import parse_methods
    f = tmp_path / "A.java"
    f.write_text("class A { void f(PendingIntent pi) { if (pi != null && pi.isActivity()) {"
                 " if (c) { throw new X(); } else { log(); return; } } H.create(1, pi, \"p\"); } }",
                 encoding="utf-8")
    cond = parse_methods(f, "A.java")[0].conditions()[0]
    assert cond.early_exit and cond.exit_kind == "mixed"


def test_per_cve_candidates_match_schema(tmp_path):
    """CVE 별 candidates.json 은 schemas.Candidate 모양(location·matched 가 CodeRef)이고, 후보 0건이어도 쓴다."""
    from aosp1day.schemas import Candidate, CodeRef
    root = _tree(tmp_path)
    result = scanner.scan(["CVE-2023-40109", "CVE-2023-40105"], aosp_root=root,
                          paths_for=lambda t: ["core/**/*.java"] if t == "api_usage" else ["services/**/*.java"],
                          patterns_dir=ROOT / "patterns", sources_dir=ROOT / "sources",
                          output_root=tmp_path / "out", max_other_hits=0)
    paths = {p.parent.name: p for p in scanner.write_per_cve(result, tmp_path / "out")}
    import json
    d = json.loads(paths["CVE-2023-40109"].read_text(encoding="utf-8"))
    c = d["candidates"][0]
    ref = {k: v for k, v in c["location"].items() if k != "class"}
    assert CodeRef(**ref).side == "aosp" and c["location"]["start_line"] == 4
    Candidate(**{k: c[k] for k in ("id", "pattern_id", "score", "label", "public")})
    assert c["missing_guard"].startswith("안전 API: readParcelableArray")
    assert json.loads(paths["CVE-2023-40105"].read_text(encoding="utf-8"))["candidates"] == []


def test_candidate_record_round_trips_through_store(tmp_path):
    """#60 리뷰 2·3: 후보 필드가 schemas.Candidate 에 있어 Store.load 후에도 남고, 메타는 generated_at, UTF-8 로 읽힌다."""
    import json
    from aosp1day.schemas import CandidateSet
    from aosp1day.storage import Store
    root = _tree(tmp_path)
    result = scanner.scan(["CVE-2023-40109"], aosp_root=root,
                          paths_for=lambda t: ["core/**/*.java"], patterns_dir=ROOT / "patterns",
                          sources_dir=ROOT / "sources", output_root=tmp_path / "out", max_other_hits=0)
    path = scanner.write_per_cve(result, tmp_path / "out")[0]
    assert "generated_at" in json.loads(path.read_text(encoding="utf-8"))["meta"]
    loaded = Store(path.parent.parent, path.parent.name).load(CandidateSet)
    c = loaded.candidates[0]
    assert c.template_id == "api_usage" and c.api == "readParcelableArray" and c.missing_check
    assert loaded.meta.generated_at


def test_candidate_id_is_unique_per_call_on_same_line():
    """#60 리뷰 4: 같은 줄의 다른 호출은 다른 ID."""
    a = scanner.candidate_id("CVE-1", "R", "F.java", "m()", 10, "foo")
    b = scanner.candidate_id("CVE-1", "R", "F.java", "m()", 10, "bar")
    assert a != b and a.startswith("CVE-1:") and a == scanner.candidate_id("CVE-1", "R", "F.java", "m()", 10, "foo")


def test_scan_rules_stops_on_unpinned_tree(tmp_path, capsys):
    """#60 리뷰 1: 고정 revision 이 아니면 기본은 중단, --allow-revision-mismatch 면 진행."""
    from aosp1day.cli import main
    root = tmp_path / "fb"
    root.mkdir()
    assert main(["scan-rules", "CVE-2023-40109", "--aosp-root", str(root),
                 "--output-root", str(tmp_path / "o")]) == 2
    assert "중단" in capsys.readouterr().err
    assert main(["scan-rules", "CVE-2023-40109", "--aosp-root", str(root), "--output-root", str(tmp_path / "o"),
                 "--allow-revision-mismatch"]) == 0


def test_tree_noise_budget_excludes_noisy_rule(tmp_path):
    # 스캔 범위 노이즈 예산 (#80): 예산을 넘은 규칙은 NOISY_TREE 로 제외, allow_noisy 면 후보를 남기고 표시만
    root = _tree(tmp_path)
    paths = {"api_usage": ["core/**/*.java"]}
    kw = dict(aosp_root=root, paths_for=lambda t: paths.get(t, ["core/**/*.java"]), expected_revision="",
              patterns_dir=ROOT / "patterns", sources_dir=ROOT / "sources", max_other_hits=0)
    r = scanner.scan(["CVE-2023-40109"], output_root=tmp_path / "a", max_tree_hits=0, **kw)
    assert r.candidates == [] and r.rules == []
    assert r.excluded[0]["reason"] == "NOISY_TREE"
    r = scanner.scan(["CVE-2023-40109"], output_root=tmp_path / "b", max_tree_hits=0, allow_noisy=True, **kw)
    assert len(r.candidates) == 1 and r.rules[0]["noisy"] is True and r.rules[0]["tree_hits"] == 1
    r = scanner.scan(["CVE-2023-40109"], output_root=tmp_path / "c", max_tree_hits=50, **kw)
    assert len(r.candidates) == 1 and r.rules[0]["noisy"] is False
