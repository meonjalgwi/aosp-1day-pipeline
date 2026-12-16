from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from aosp1day.dashboard import data

ROOT = Path(__file__).resolve().parents[1]
OFFICIAL = ["CVE-2023-40094", "CVE-2023-40105", "CVE-2023-40109", "CVE-2023-40111", "CVE-2024-0037"]


def _raw(name: str) -> dict:
    """dataset/ 원본 JSON. 기대값은 화면 코드가 아니라 이 파일에서 직접 계산한다 (데이터가 바뀌어도 덜 깨지게)."""
    return json.loads((ROOT / "dataset" / name).read_text(encoding="utf-8"))


def _raw_hold_text(cve: str) -> str:
    """inventory 원본의 hold_reasons + hold_reason_codes 로 만든 '보류 — 코드 (설명), …' 문구."""
    inv = _raw("cve_inventory.json")
    case = next(c for c in inv["cases"] if c["patch"]["cve"] == cve)
    codes = inv["hold_reason_codes"]
    return "보류 — " + ", ".join(f"{c} ({codes[c]})" for c in case["hold_reasons"])


def _raw_hold_counts() -> list[tuple[str, int]]:
    """inventory 원본 hold_reasons 코드별 기록 수 (건수 내림차순 → 코드순)."""
    from collections import Counter
    counts = Counter(code for c in _raw("cve_inventory.json")["cases"] for code in c.get("hold_reasons", []) or [])
    return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))


# ----------------------------------------------------------------- CVE 목록


def test_cve_list_has_one_row_per_cve() -> None:
    """기록은 27줄(inventory 24 + excluded 3)이지만 서로 다른 CVE 는 26개 → 26줄 (12/17 ASB 2026-03 9건 추가)."""
    entries = data.load_cve_list()
    assert len(entries) == 26
    assert len({e.cve_id for e in entries}) == 26
    assert sum(len(e.statuses) for e in entries) == 27
    assert [e.cve_id for e in entries].count("CVE-2025-48549") == 1


def test_status_counts() -> None:
    counts = data.status_counts(data.load_cve_list())
    # 48549 는 NEEDS_WORK·EXCLUDED 양쪽에 한 번씩 센다. 기대값은 두 원본 파일에서 직접 센다
    from collections import Counter
    expected = Counter(c["patch"]["support_status"] for c in _raw("cve_inventory.json")["cases"])
    expected["EXCLUDED"] += len(_raw("excluded_cases.json")["cases"])
    assert counts == dict(expected)
    # #57 이후 CVE-2025-0086 이 READY (대표 결과 세트 밖, PR #57 Q1)
    assert {e.cve_id: e for e in data.load_cve_list()}["CVE-2025-0086"].statuses[0].status == "READY"


def test_cve_list_merges_inventory_and_excluded() -> None:
    entries = {e.cve_id: e for e in data.load_cve_list()}
    inventory = json.loads((ROOT / "dataset/cve_inventory.json").read_text(encoding="utf-8"))
    excluded = json.loads((ROOT / "dataset/excluded_cases.json").read_text(encoding="utf-8"))
    expected = {c["patch"]["cve"] for c in inventory["cases"]} | {c["cve"] for c in excluded["cases"]}
    assert set(entries) == expected

    native = entries["CVE-2023-40091"]
    assert native.status_values == ["EXCLUDED"]
    assert native.statuses[0].reason == "NATIVE_CODE"
    assert native.statuses[0].reason_text  # reason_codes 설명이 붙는다

    assert entries["CVE-2021-0327"].status_values == ["HISTORICAL"]
    for cve in OFFICIAL:
        assert entries[cve].status_values == ["READY"]
        assert not entries[cve].conflict


def test_cve_with_two_statuses_keeps_both_and_flags_conflict() -> None:
    entry = {e.cve_id: e for e in data.load_cve_list()}["CVE-2025-48549"]
    assert entry.conflict
    assert sorted(entry.status_values) == ["EXCLUDED", "NEEDS_WORK"]
    files = {s.source_file: s for s in entry.statuses}
    assert files["cve_inventory.json"].status == "NEEDS_WORK"
    assert files["excluded_cases.json"].reason == "NATIVE_CODE"
    assert entry.status_label == "NEEDS_WORK / EXCLUDED"


def test_cve_list_is_sorted_by_status_then_id() -> None:
    entries = data.load_cve_list()
    ranks = [data.STATUS_ORDER.index(e.statuses[0].status) for e in entries]
    assert ranks == sorted(ranks)


def test_cve_list_missing_files_returns_empty(tmp_path: Path) -> None:
    assert data.load_cve_list(root=tmp_path) == []


# ----------------------------------------------------------------- 취약 패턴


@pytest.mark.parametrize(
    ("cve", "ptype", "roles"),
    [
        ("CVE-2023-40105", "GUARD_ADDITION", ["Source", "Guard", "Sink"]),
        ("CVE-2023-40111", "PRECONDITION_ADDITION", ["추가된 조건", "대상 API"]),
        ("CVE-2023-40109", "API_REPLACEMENT", ["위험 API", "안전 API"]),
    ],
)
def test_pattern_roles_for_three_types(cve: str, ptype: str, roles: list[str]) -> None:
    got_type, got_roles = data.pattern_roles(data.load_pattern(cve))
    assert got_type == ptype
    assert got_roles is not None
    assert [r.name for r in got_roles] == roles
    assert all(r.items for r in got_roles), [r.name for r in got_roles if not r.items]


def test_guard_role_keeps_type_and_api() -> None:
    _, roles = data.pattern_roles(data.load_pattern("CVE-2023-40105"))
    guard = next(r for r in roles if r.name == "Guard")
    assert guard.items[0]["types"] == ["UID_PACKAGE_BINDING"]
    assert guard.items[0]["apis"] == ["enforceCallingPackage"]


def test_all_official_patterns_load() -> None:
    for cve in OFFICIAL:
        ptype, roles = data.pattern_roles(data.load_pattern(cve))
        assert roles is not None, cve


def test_pattern_missing_or_unsupported() -> None:
    assert data.load_pattern("CVE-0000-0000") is None
    assert data.pattern_roles(None) == ("", None)
    assert data.pattern_roles({"vuln_pattern": {"pattern_type": "OTHER"}}) == ("OTHER", None)


# ----------------------------------------------------------------- 탐지 규칙


@pytest.mark.parametrize("cve", OFFICIAL)
def test_rule_result_found_by_folder_structure(cve: str) -> None:
    result = data.load_rule_result(cve)
    assert result is not None
    assert result.status == "PASS"
    assert result.before_detected and result.after_clean
    kinds = sorted(f.kind for f in result.rule_files)
    assert kinds == ["json", "scm"]


def test_rule_result_ignores_path_values_in_json(tmp_path: Path) -> None:
    """JSON 의 rule_file 이 엉뚱한 곳을 가리켜도 폴더 구조로 찾는다."""
    src = ROOT / "examples/output/CVE-2023-40105"
    dst = tmp_path / "examples/output/CVE-2023-40105"
    shutil.copytree(src, dst)
    raw = json.loads((dst / "validation_result.json").read_text(encoding="utf-8"))
    raw["rule_file"] = "/nowhere/x.json"
    raw["query_file"] = "/nowhere/x.scm"
    (dst / "validation_result.json").write_text(json.dumps(raw), encoding="utf-8")
    result = data.load_rule_result("CVE-2023-40105", root=tmp_path)
    assert {f.name for f in result.rule_files} == {
        "CVE-2023-40105-perm_guard.json",
        "CVE-2023-40105-perm_guard.scm",
    }


@pytest.mark.parametrize("cve", OFFICIAL)
def test_other_hits_without_limit_is_not_a_pass(cve: str) -> None:
    """max_other_hits 가 null 이면 ③ 을 통과로 단정하지 않는다 (docs/design.md 차분 검증 N값 미정).

    PR #55 이후 대표 결과 5건은 모두 패치 후 다른 위치 0건.
    """
    result = data.load_rule_result(cve)
    assert result.raw["max_other_hits"] is None
    assert result.other.count == 0
    assert result.other.limit is None
    assert result.other.state == "no_limit"
    assert result.other.label == "0건"
    assert result.other.limit_label == "허용 상한: 미정"


def test_other_hits_n_without_limit_from_file(tmp_path: Path) -> None:
    """실제 데이터에 1건 이상 사례가 없어도 'N건' + '허용 상한: 미정' 경로를 검사한다.

    repo 의 결과를 tmp_path 로 복사한 뒤 after.other_hits 만 바꾼 가짜 validation_result.json.
    """
    src = ROOT / "examples/output/CVE-2023-40111"
    dst = tmp_path / "examples/output/CVE-2023-40111"
    shutil.copytree(src, dst)
    path = dst / "validation_result.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["after"]["other_hits"] = 2
    raw["max_other_hits"] = None
    path.write_text(json.dumps(raw), encoding="utf-8")

    result = data.load_rule_result("CVE-2023-40111", root=tmp_path)
    assert result.other.count == 2
    assert result.other.state == "no_limit"
    assert result.other.label == "2건"
    assert result.other.limit_label == "허용 상한: 미정"


def test_other_hits_with_limit() -> None:
    assert data.OtherHitsCheck(count=1, limit=3).state == "within"
    assert data.OtherHitsCheck(count=4, limit=3).state == "over"
    assert data.OtherHitsCheck(count=0, limit=0).label == "0건"
    assert data.OtherHitsCheck(count=0, limit=0).limit_label == "허용 상한: 0건"
    assert data.OtherHitsCheck(count=4, limit=3).limit_label == "허용 상한: 3건"


def test_rule_result_missing() -> None:
    assert data.load_rule_result("CVE-2025-0086") is None


# ----------------------------------------------------------------- 기준선 정답 일치


def test_baseline_match_same_as_ruleengine_test() -> None:
    """test_ruleengine.py::test_baseline_detection_locations_match_ground_truth 와 같은 결과 (2/2)."""
    match = data.baseline_match()
    assert match is not None
    assert (match.matched, match.total) == (2, 2)
    assert match.per_cve == {"CVE-2023-40105": True, "CVE-2024-0037": True}
    truth = json.loads((ROOT / "baselines/ground_truth.json").read_text(encoding="utf-8"))
    assert match.is_draft == (truth["status"] != "agreed")


def _copy_baseline_inputs(tmp_path: Path) -> None:
    shutil.copytree(ROOT / "examples/output", tmp_path / "examples/output")
    (tmp_path / "baselines").mkdir()
    shutil.copy(ROOT / "baselines/ground_truth.json", tmp_path / "baselines/ground_truth.json")


def test_baseline_draft_label_disappears_when_agreed(tmp_path: Path) -> None:
    _copy_baseline_inputs(tmp_path)
    path = tmp_path / "baselines/ground_truth.json"
    truth = json.loads(path.read_text(encoding="utf-8"))

    truth["status"] = "draft"
    path.write_text(json.dumps(truth), encoding="utf-8")
    assert data.baseline_match(root=tmp_path).label == "기준선 정답 일치 2/2 · 정답 초안(draft)"

    truth["status"] = "agreed"
    path.write_text(json.dumps(truth), encoding="utf-8")
    assert data.baseline_match(root=tmp_path).label == "기준선 정답 일치 2/2"


def test_baseline_mismatch_when_line_differs(tmp_path: Path) -> None:
    _copy_baseline_inputs(tmp_path)
    path = tmp_path / "baselines/ground_truth.json"
    truth = json.loads(path.read_text(encoding="utf-8"))
    truth["cases"][0]["manual"]["detection_locations"]["before_hits"][0]["sink_line"] += 1
    path.write_text(json.dumps(truth), encoding="utf-8")
    match = data.baseline_match(root=tmp_path)
    assert (match.matched, match.total) == (1, 2)


def test_baseline_without_rule_result(tmp_path: Path) -> None:
    (tmp_path / "baselines").mkdir()
    shutil.copy(ROOT / "baselines/ground_truth.json", tmp_path / "baselines/ground_truth.json")
    match = data.baseline_match(root=tmp_path)
    assert (match.matched, match.total) == (0, 2)
    assert set(match.per_cve.values()) == {None}
    assert data.baseline_match(root=tmp_path / "none") is None


# ----------------------------------------------------------------- 패치 정보


def test_source_and_snippet() -> None:
    src = data.load_source("CVE-2023-40105")
    assert src is not None
    assert src.diff and src.diff.startswith("diff --git")
    file = "services/core/java/com/android/server/am/ActivityManagerService.java"
    start, text = src.snippet("after", file, 12938, context=2)
    assert start == 12936
    assert "enforceCallingPackage(agentPackageName, callingUid)" in text
    assert src.snippet("after", "no/such/File.java", 1) is None
    assert data.load_source("CVE-2023-40091") is None


# ----------------------------------------------------------------- 아직 없는 산출물


def test_optional_artifacts_missing_return_none(tmp_path: Path) -> None:
    for name in data.OPTIONAL_ARTIFACTS:
        assert data.load_optional("CVE-2023-40105", name, root=tmp_path) is None
    assert data.load_eval(root=tmp_path) is None
    assert data.load_candidates("CVE-2023-40105", root=tmp_path) is None
    assert data.label_progress(None) is None


def _write_both(tmp_path: Path, name: str = "report.md") -> None:
    for folder, value in (("output", "local"), ("examples/output", "example")):
        p = tmp_path / folder / "CVE-X"
        p.mkdir(parents=True)
        (p / name).write_text(value, encoding="utf-8")


def test_optional_reads_examples_only_by_default(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """기본은 examples/output/ 만 읽는다 (#54). 로컬 output/ 는 사람마다 달라서 쓰지 않음."""
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    _write_both(tmp_path)
    assert data.load_optional("CVE-X", "report.md", root=tmp_path) == "example"

    only_local = tmp_path / "output/CVE-Y"
    only_local.mkdir(parents=True)
    (only_local / "report.md").write_text("local", encoding="utf-8")
    (tmp_path / "output/eval.json").write_text("{}", encoding="utf-8")
    assert data.load_optional("CVE-Y", "report.md", root=tmp_path) is None
    assert data.load_eval(root=tmp_path) is None


def test_optional_local_output_when_enabled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _write_both(tmp_path)
    assert data.load_optional("CVE-X", "report.md", root=tmp_path, local_output=True) == "local"

    monkeypatch.setenv(data.LOCAL_OUTPUT_ENV, "1")
    assert data.local_output_enabled()
    assert data.load_optional("CVE-X", "report.md", root=tmp_path) == "local"
    # 인자가 환경변수보다 우선
    assert data.load_optional("CVE-X", "report.md", root=tmp_path, local_output=False) == "example"

    monkeypatch.setenv(data.LOCAL_OUTPUT_ENV, "0")
    assert not data.local_output_enabled()


def test_candidates_and_progress(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """후보 파일 형식(RankedCandidates.candidates)만 확인. 파일은 tmp_path 에만 만든다."""
    p = tmp_path / "examples/output/CVE-X"
    p.mkdir(parents=True)
    (p / "ranked_candidates.json").write_text(
        json.dumps({"candidates": [{"id": "a", "label": "tp"}, {"id": "b", "label": "unreviewed"}]}),
        encoding="utf-8",
    )
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    cands = data.load_candidates("CVE-X", root=tmp_path)
    assert [c["id"] for c in cands] == ["a", "b"]
    progress = data.label_progress(cands)
    assert (progress.labeled, progress.total, progress.ratio) == (1, 2, 0.5)
    assert data.label_progress([]).ratio == 0.0


# ----------------------------------------------------------------- advisory (PR #57) · 기준 공지


def _inventory_with_advisory(tmp_path: Path, cve: str, advisory: dict) -> Path:
    shutil.copytree(ROOT / "dataset", tmp_path / "dataset")
    path = tmp_path / "dataset/cve_inventory.json"
    inv = json.loads(path.read_text(encoding="utf-8"))
    for case in inv["cases"]:
        if case["patch"]["cve"] == cve:
            case["advisory"] = advisory
    path.write_text(json.dumps(inv, ensure_ascii=False), encoding="utf-8")
    return tmp_path


def _inventory_without_advisory(tmp_path: Path) -> Path:
    """advisory 를 모두 뺀 가짜 inventory (PR #57 merge 여부와 무관하게 '없음' 경우를 검사)."""
    shutil.copytree(ROOT / "dataset", tmp_path / "dataset")
    path = tmp_path / "dataset/cve_inventory.json"
    inv = json.loads(path.read_text(encoding="utf-8"))
    for case in inv["cases"]:
        case.pop("advisory", None)
    path.write_text(json.dumps(inv, ensure_ascii=False), encoding="utf-8")
    return tmp_path


def test_entry_fields_without_advisory(tmp_path: Path) -> None:
    root = _inventory_without_advisory(tmp_path)
    entry = {e.cve_id: e for e in data.load_cve_list(root=root)}["CVE-2023-40105"]
    assert entry.guard_type == "UID_PACKAGE_BINDING"
    assert "ActivityManagerService.backupAgentCreated (modified)" in entry.changed_methods
    # advisory 없음 → 모두 빈 값 (화면은 "–"), 기준 공지 ⓘ 없음
    assert entry.advisory == {}
    assert (entry.severity, entry.component, entry.affected_versions) == ("", "", [])
    assert (entry.advisory_bulletin, entry.advisory_type) == ("", "")
    assert data.bulletin_note(entry) is None


def test_entry_fields_with_advisory(tmp_path: Path) -> None:
    root = _inventory_with_advisory(
        tmp_path,
        "CVE-2023-40105",
        {"bulletin": "2023-11-01", "component": "Framework", "type": "EoP", "severity": "High",
         "affected_versions": ["13", "14"]},
    )
    entry = {e.cve_id: e for e in data.load_cve_list(root=root)}["CVE-2023-40105"]
    assert entry.advisory_type == "EoP"
    assert entry.severity == "High"
    assert entry.component == "Framework"
    assert entry.affected_versions == ["13", "14"]
    assert data.bulletin_note(entry) is None  # 2023-11 과 2023-11-01 은 같은 공지


def test_bulletin_note_when_values_differ(tmp_path: Path) -> None:
    root = _inventory_with_advisory(tmp_path, "CVE-2024-0037", {"bulletin": "2025-02-01"})
    entry = {e.cve_id: e for e in data.load_cve_list(root=root)}["CVE-2024-0037"]
    note = data.bulletin_note(entry)
    assert note is not None
    assert "2024-02" in note and "CVE 레코드(NVD) 기준" in note
    assert "2025-02-01" in note and "ASB 공지 표 기준" in note
    assert "회고 검증 기준" not in note and "정리 중" not in note   # retro_cutoff_at 없음


def test_bulletin_note_retro_cutoff(tmp_path: Path) -> None:
    """retro_cutoff_at 이 있으면 bulletin 이 같아도 회고 기준 줄을 넣는다. 값은 가짜."""
    root = _inventory_with_advisory(tmp_path, "CVE-2023-40105", {
        "bulletin": "2023-11-01", "retro_cutoff_at": "2000-01-01T00:00:00+00:00", "retro_cutoff_basis": "가짜 근거"})
    entry = {e.cve_id: e for e in data.load_cve_list(root=root)}["CVE-2023-40105"]
    assert data.bulletin_note(entry) == "- 회고 검증 기준: **2000-01-01T00:00:00+00:00** — 가짜 근거"


def test_bulletin_note_real_0037() -> None:
    """실제 inventory 의 CVE-2024-0037: 두 bulletin + 회고 기준 (기대값은 inventory 원본에서)."""
    case = next(c for c in _raw("cve_inventory.json")["cases"] if c["patch"]["cve"] == "CVE-2024-0037")
    adv = case["advisory"]
    entry = {e.cve_id: e for e in data.load_cve_list()}["CVE-2024-0037"]
    assert data.bulletin_note(entry) == "\n".join([
        f"- 인벤토리 bulletin: **{case['bulletin']}** — CVE 레코드(NVD) 기준",
        f"- advisory.bulletin: **{adv['bulletin']}** — ASB 공지 표 기준",
        f"- 회고 검증 기준: **{adv['retro_cutoff_at']}** — {adv['retro_cutoff_basis']}",
    ])


# ----------------------------------------------------------------- 제외 기록 (excluded_cases.json)


def test_exclusions_keep_detail_and_scope_separate() -> None:
    """detail 은 원문 그대로, scope 는 따로 (예전처럼 'scope. detail' 로 합치지 않음)."""
    entries = {e.cve_id: e for e in data.load_cve_list()}
    excluded = json.loads((ROOT / "dataset/excluded_cases.json").read_text(encoding="utf-8"))
    raw = {c["cve"]: c for c in excluded["cases"]}
    for cve, case in raw.items():
        [s] = entries[cve].exclusions
        assert s.reason == case["exclude_reason"]
        assert s.detail == case.get("detail", "")
        assert s.scope == case.get("scope", "")
    assert entries["CVE-2023-40105"].exclusions == []
    # 48549 는 inventory 기록 + excluded 기록
    both = entries["CVE-2025-48549"]
    assert [s.source_file for s in both.statuses] == ["cve_inventory.json", "excluded_cases.json"]
    assert both.exclusions[0].scope


# ----------------------------------------------------------------- patch.diff


def test_patch_diff_present_and_missing(tmp_path: Path) -> None:
    """sources/<CVE>/patch.diff 는 원문 그대로, 없으면 None. 가짜 파일은 tmp_path 에만."""
    folder = tmp_path / "sources/CVE-0000-0001"
    folder.mkdir(parents=True)
    raw = "diff --git a/X.java b/X.java\n--- a/X.java\n+++ b/X.java\n@@ -1 +1 @@\n-old\n+new\n"
    (folder / "patch.diff").write_text(raw, encoding="utf-8")
    assert data.load_patch_diff("CVE-0000-0001", root=tmp_path) == raw
    assert data.load_patch_diff("CVE-0000-0002", root=tmp_path) is None


def test_patch_diff_official_files_unchanged() -> None:
    for cve in OFFICIAL:
        text = data.load_patch_diff(cve)
        assert text == (ROOT / "sources" / cve / "patch.diff").read_text(encoding="utf-8")
    assert data.load_patch_diff("CVE-2023-21029") is None


def test_entry_commit_fields() -> None:
    entry = {e.cve_id: e for e in data.load_cve_list()}["CVE-2023-40109"]
    assert entry.commit.startswith("387d258c")
    assert entry.parent_commit.startswith("935eb5ed")
    assert entry.changed_files == ["core/java/android/hardware/usb/UsbConfiguration.java"]


# ----------------------------------------------------------------- 탐지 규칙: 필드 · 로컬 output


@pytest.mark.parametrize("cve", OFFICIAL)
def test_rule_result_fields_from_validation_result(cve: str) -> None:
    raw = json.loads((ROOT / f"examples/output/{cve}/validation_result.json").read_text(encoding="utf-8"))
    result = data.load_rule_result(cve)
    assert result.before_matched_target_ids == raw["before"]["matched_target_ids"]
    assert result.after_matched_target_ids == raw["after"]["matched_target_ids"]
    assert result.analysis_scope == raw["analysis_scope"] == "same_method_order"
    assert result.path_sensitive is False and result.caller_guard_checked is False


def _copy_result(dst_root: Path, folder: str, cve: str, status: str) -> None:
    dst = dst_root / folder / cve
    shutil.copytree(ROOT / "examples/output" / cve, dst)
    path = dst / "validation_result.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["status"] = status
    path.write_text(json.dumps(raw), encoding="utf-8")


def test_rule_result_local_output_rule(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """다른 로더와 같은 규칙: 기본은 examples/output, 켜면 output/ 을 먼저."""
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    cve = "CVE-2023-40105"
    _copy_result(tmp_path, "examples/output", cve, "PASS")
    _copy_result(tmp_path, "output", cve, "WARN")
    assert data.load_rule_result(cve, root=tmp_path).status == "PASS"
    assert data.load_rule_result(cve, root=tmp_path, local_output=True).status == "WARN"
    monkeypatch.setenv(data.LOCAL_OUTPUT_ENV, "1")
    assert data.load_rule_result(cve, root=tmp_path).status == "WARN"
    assert data.load_rule_result(cve, root=tmp_path, local_output=False).status == "PASS"


def test_rule_result_local_output_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """output/ 에만 있으면 기본 설정에서는 없음, 켜면 읽음."""
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    _copy_result(tmp_path, "output", "CVE-2023-40109", "FAIL")
    assert data.load_rule_result("CVE-2023-40109", root=tmp_path) is None
    assert data.load_rule_result("CVE-2023-40109", root=tmp_path, local_output=True).status == "FAIL"


# ----------------------------------------------------------------- 줄 번호 기준 (실제 sources 와 대조)


def test_line_basis_text() -> None:
    assert data.line_basis("before") == "줄 번호: 패치 전 코드 기준"
    assert data.line_basis("after") == "줄 번호: 패치 후 코드 기준"
    assert data.line_basis(None) == "" and data.line_basis("x") == ""
    assert "source" not in data.LINE_SIDE


def _starts_at(cve: str, side: str, file: str, line: int, snippet: str) -> bool:
    """sources/<CVE>/<side>/<file> 의 line 줄에서 snippet(여러 줄이면 첫 줄)이 시작하는지.

    공백은 무시한다. 소스에서 한 문장이 여러 줄로 나뉘어 있으면 다음 줄까지 이어 붙여 비교한다.
    """
    path = ROOT / "sources" / cve / side / file
    if not path.is_file():
        return False
    lines = path.read_text(encoding="utf-8").splitlines()
    if not 0 < line <= len(lines):
        return False
    first = "".join(snippet.splitlines()[0].split()).rstrip(";")
    if not first:
        return False
    head_len = len("".join(lines[line - 1].split()))
    joined = "".join("".join(x.split()) for x in lines[line - 1:line + 30])
    return any(joined.startswith(first, i) for i in range(head_len))


def _located_items(cve: str) -> list[tuple[str, str, dict]]:
    """(이름, 기준 쪽, 항목): 패턴 역할(LINE_SIDE) + evidence(side) + validation hits."""
    vp = data.load_pattern(cve)["vuln_pattern"]
    out = []
    for key, side in data.LINE_SIDE.items():
        value = vp.get(key)
        items = (value or {}).get("locations", []) if key == "guard" else (value or [])
        out += [(f"{key}[{i}]", side, it) for i, it in enumerate(items)]
    out += [(f"evidence[{i}]", ev["side"], ev) for i, ev in enumerate(vp.get("evidence", []))]
    result = data.load_rule_result(cve, local_output=False)
    out += [(f"before.hits[{i}]", "before", h) for i, h in enumerate(result.before_hits)]
    out += [(f"after.hits[{i}]", "after", h) for i, h in enumerate(result.after_hits)]
    return out


@pytest.mark.parametrize("cve", OFFICIAL)
def test_line_side_matches_sources(cve: str) -> None:
    """역할별 줄 기준 표(LINE_SIDE)·evidence side·hits 기준이 실제 before/after 파일과 맞는지."""
    items = _located_items(cve)
    assert items
    wrong = []
    for name, side, it in items:
        snippet = it.get("snippet") or it.get("text") or ""
        if not _starts_at(cve, side, it["file"], it["line"], snippet):
            wrong.append((name, side, it["file"], it["line"], snippet))
    assert not wrong, wrong


def test_unsafe_api_line_is_not_after_code() -> None:
    """40109: 175행은 양쪽에 있지만 위험 API snippet 은 패치 전 코드에만 있다."""
    unsafe = data.load_pattern("CVE-2023-40109")["vuln_pattern"]["unsafe_api"][0]
    assert _starts_at("CVE-2023-40109", "before", unsafe["file"], unsafe["line"], unsafe["snippet"])
    assert not _starts_at("CVE-2023-40109", "after", unsafe["file"], unsafe["line"], unsafe["snippet"])


# ----------------------------------------------------------------- 변종 후보 · 화면용 경로

# design.md §2 Candidate 필드만 쓴 가짜 후보 (tmp_path 에만 씀)
FAKE_CANDIDATE = {
    "id": "c0ffee000001", "pattern_id": "p-1",
    "location": {"file": "services/X.java", "side": "aosp", "start_line": 10, "method": "doX(int)"},
    "matched": {"sink": {"file": "services/X.java", "side": "aosp", "start_line": 12}},
    "score": 0.7, "label": "unreviewed", "public": False,
    "missing_guard": "UID_PACKAGE_BINDING", "reachability": "partial",
    "review": {"verdict": "likely"}, "retro": {"later_cve": "CVE-0000-0002", "level": "guard"},
    "status": "open",
}


def test_candidates_keep_public_and_map_columns(tmp_path: Path) -> None:
    folder = tmp_path / "examples/output/CVE-X"
    folder.mkdir(parents=True)
    second = dict(FAKE_CANDIDATE, id="c0ffee000002", public=True, review=None, retro=None)
    (folder / "candidates.json").write_text(json.dumps({"candidates": [FAKE_CANDIDATE, second]}), encoding="utf-8")
    cands = data.load_candidates("CVE-X", root=tmp_path, local_output=False)
    assert [c["public"] for c in cands] == [False, True]          # public 을 버리지 않음
    assert cands[0] == FAKE_CANDIDATE                              # 원래 dict 그대로
    fp_labels = {"labels": {"c0ffee000001": {"label": "fp", "fp_reason": "INTERNAL_ONLY"}}}
    rows = [data.candidate_row(c, fp_labels) for c in cands]
    assert list(rows[0]) == list(data.CANDIDATE_COLUMNS)
    assert rows[0] == {"서비스": "services/X.java", "메서드": "doX(int)", "Sink": "services/X.java:12",
                       "누락 Guard": "UID_PACKAGE_BINDING", "점수": data.SCORE_NONE, "검토": "likely", "라벨": "fp",
                       "fp 사유": "INTERNAL_ONLY", "회고": "CVE-0000-0002 · guard"}
    # candidates.json(M6) 에서 읽었으므로 점수는 '–' (#93). 같은 내용을 ranked_candidates.json 으로 두면 파일 값
    (folder / "ranked_candidates.json").write_text(json.dumps({"candidates": [FAKE_CANDIDATE]}), encoding="utf-8")
    ranked = data.load_candidates("CVE-X", root=tmp_path, local_output=False)
    assert data.candidate_row(ranked[0], fp_labels)["점수"] == FAKE_CANDIDATE["score"] == 0.7
    # 두 번째 후보는 labels 에 없음 → 라벨은 candidates.json 값, 위치는 비공개
    assert rows[1]["라벨"] == "unreviewed" and rows[1]["메서드"] == data.PRIVATE_TEXT
    assert len(data.CANDIDATE_COLUMNS) == 9
    assert "도달성" not in data.CANDIDATE_COLUMNS and "상태" not in data.CANDIDATE_COLUMNS
    assert rows[1]["검토"] == "" and rows[1]["회고"] == ""


def test_display_path(tmp_path: Path) -> None:
    inside = tmp_path / "output/CVE-1/rules/r.json"
    assert data.display_path(str(inside), root=tmp_path) == "output/CVE-1/rules/r.json"
    assert data.display_path("/elsewhere/a/b.scm", root=tmp_path) == "<저장소 밖>/b.scm"
    assert data.display_path("C:\\Users\\me\\r.json", root=tmp_path) == "<저장소 밖>/r.json"
    for keep in ("output/x.json", "// note", "/* c */", "x.doA(i)", 12, None):
        assert data.display_path(keep, root=tmp_path) == keep
    masked = data.mask_abs_paths({"a": [str(inside), {"b": "/x/y.json"}], "n": 1}, root=tmp_path)
    assert masked == {"a": ["output/CVE-1/rules/r.json", {"b": "<저장소 밖>/y.json"}], "n": 1}


def test_display_path_windows_form() -> None:
    """Windows 형태 경로도 먼저 저장소 기준 상대 경로를 시도하고, 밖일 때만 '<저장소 밖>' (#59 현아 님 리뷰).

    Linux 에서도 확인할 수 있게 저장소 루트를 PureWindowsPath 로 준다. 값은 가짜 경로.
    """
    from pathlib import PureWindowsPath
    root = PureWindowsPath("C:/work/aosp-1day-pipeline")
    inside = "C:\\work\\aosp-1day-pipeline\\examples\\output\\CVE-1\\rules\\r.json"
    assert data.display_path(inside, root=root) == "examples/output/CVE-1/rules/r.json"
    assert data.display_path("c:/WORK/aosp-1day-pipeline/sources/A.java", root=root) == "sources/A.java"   # 대소문자 무시
    assert data.display_path("C:\\Users\\me\\r.json", root=root) == "<저장소 밖>/r.json"
    assert data.display_path("D:\\work\\aosp-1day-pipeline\\x.json", root=root) == "<저장소 밖>/x.json"
    assert data.display_path("C:\\work\\aosp-1day-pipeline\\..\\secret\\k.json", root=root) == "<저장소 밖>/k.json"
    assert data.display_path("/home/me/aosp-1day-pipeline/x.json", root=root) == "<저장소 밖>/x.json"   # 다른 OS 형식
    masked = data.mask_abs_paths({"query_file": inside, "n": 1}, root=root)
    assert masked == {"query_file": "examples/output/CVE-1/rules/r.json", "n": 1}


def test_display_path_windows_form_not_under_cwd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Linux 에서 C:\\… 를 resolve 하면 현재 폴더 아래로 붙는다. 현재 폴더가 저장소 루트여도 '<저장소 밖>' 이어야 한다."""
    monkeypatch.chdir(tmp_path)
    assert data.display_path("C:\\Users\\me\\r.json", root=tmp_path) == "<저장소 밖>/r.json"


# ----------------------------------------------------------------- 처리 상태와 이유 (final-demo §2)


def _fake_repo(tmp_path: Path, inventory_cases: list[dict], excluded_cases: list[dict] | None = None,
               inventory_extra: dict | None = None) -> Path:
    """tmp_path 에 가짜 inventory·excluded. repo 에는 아무것도 만들지 않는다."""
    ds = tmp_path / "dataset"
    ds.mkdir()
    (ds / "cve_inventory.json").write_text(
        json.dumps({"cases": inventory_cases, **(inventory_extra or {})}), encoding="utf-8")
    (ds / "excluded_cases.json").write_text(json.dumps({
        "reason_codes": {"FAKE_CODE": "가짜 설명"}, "cases": excluded_cases or []}), encoding="utf-8")
    return tmp_path


def _inv(cve: str, status: str, **extra) -> dict:
    return {"patch": {"cve": cve, "support_status": status}, **extra}


def _status(root: Path, cve: str) -> data.Processing:
    entry = {e.cve_id: e for e in data.load_cve_list(root)}[cve]
    return data.processing_status(entry, root=root)


def test_processing_representative(tmp_path: Path) -> None:
    root = _fake_repo(tmp_path, [_inv("CVE-0000-0001", "READY")])
    (root / "patterns").mkdir()
    (root / "patterns/CVE-0000-0001.json").write_text("{}", encoding="utf-8")
    assert not _status(root, "CVE-0000-0001").representative          # 패턴만 있으면 아님
    (root / "examples/output/CVE-0000-0001").mkdir(parents=True)
    p = _status(root, "CVE-0000-0001")
    assert p.representative and p.text == "대표 결과" and p.reasons == []


def test_processing_ready_outside_set(tmp_path: Path) -> None:
    root = _fake_repo(tmp_path, [_inv("CVE-0000-0001", "READY")])
    assert _status(root, "CVE-0000-0001").text == "대표 결과 세트 밖"


def test_processing_needs_work_without_and_with_hold_reasons(tmp_path: Path) -> None:
    root = _fake_repo(
        tmp_path,
        [_inv("CVE-0000-0001", "NEEDS_WORK"),
         _inv("CVE-0000-0002", "NEEDS_WORK", hold_reasons=["FAKE_HOLD", "NO_TEXT"]),
         _inv("CVE-0000-0003", "NEEDS_WORK", hold_reasons=[])],
        inventory_extra={"hold_reason_codes": {"FAKE_HOLD": "가짜 보류 설명"}},
    )
    assert _status(root, "CVE-0000-0001").text == "보류 — 보류 사유 기록 없음"
    assert _status(root, "CVE-0000-0002").text == "보류 — FAKE_HOLD (가짜 보류 설명), NO_TEXT"
    assert _status(root, "CVE-0000-0003").text == "보류 — hold_reasons 비어 있음"
    # 개요 상단 한 줄용: 코드만 " · " 로, 설명은 ⓘ (설명이 없는 코드는 코드만)
    assert _status(root, "CVE-0000-0002").short_without("EXCLUDED") == (
        "보류 — FAKE_HOLD · NO_TEXT", "- **FAKE_HOLD**: 가짜 보류 설명\n- **NO_TEXT**")
    # 설명이 따로 없는 경우는 긴 문구 그대로, ⓘ 없음
    assert _status(root, "CVE-0000-0001").short_without("EXCLUDED") == ("보류 — 보류 사유 기록 없음", "")
    assert _status(root, "CVE-0000-0003").short_without("EXCLUDED") == ("보류 — hold_reasons 비어 있음", "")


def test_processing_historical(tmp_path: Path) -> None:
    root = _fake_repo(tmp_path, [_inv("CVE-0000-0001", "HISTORICAL")])
    assert _status(root, "CVE-0000-0001").text == "범위(2023~2025) 밖 참고용"
    assert _status(root, "CVE-0000-0001").short_without("EXCLUDED") == ("범위(2023~2025) 밖 참고용", "")


def test_processing_excluded_and_two_statuses(tmp_path: Path) -> None:
    root = _fake_repo(
        tmp_path,
        [_inv("CVE-0000-0002", "NEEDS_WORK")],
        [{"cve": "CVE-0000-0001", "exclude_reason": "FAKE_CODE", "detail": "가짜 상세"},
         {"cve": "CVE-0000-0002", "exclude_reason": "FAKE_CODE", "detail": "부분 제외 상세"}],
    )
    assert _status(root, "CVE-0000-0001").text == "제외 — FAKE_CODE (가짜 설명) · 가짜 상세"
    two = _status(root, "CVE-0000-0002")
    assert [r.status for r in two.reasons] == ["NEEDS_WORK", "EXCLUDED"]
    assert two.text == "보류 — 보류 사유 기록 없음 / 제외 — FAKE_CODE (가짜 설명) · 부분 제외 상세"
    assert two.text_without("EXCLUDED") == "보류 — 보류 사유 기록 없음"
    assert _status(root, "CVE-0000-0001").text_without("EXCLUDED") == ""
    # 짧은 판: 제외는 코드만, 설명(reason_codes)과 상세는 ⓘ
    assert _status(root, "CVE-0000-0001").short_without("") == (
        "제외 — FAKE_CODE", "- **FAKE_CODE**: 가짜 설명\n\n가짜 상세")
    assert two.short_without("EXCLUDED") == ("보류 — 보류 사유 기록 없음", "")


def test_processing_short_representative_and_outside_set(tmp_path: Path) -> None:
    root = _fake_repo(tmp_path, [_inv("CVE-0000-0001", "READY"), _inv("CVE-0000-0002", "READY")])
    (root / "patterns").mkdir()
    (root / "patterns/CVE-0000-0001.json").write_text("{}", encoding="utf-8")
    (root / "examples/output/CVE-0000-0001").mkdir(parents=True)
    assert _status(root, "CVE-0000-0001").short_without("EXCLUDED") == ("대표 결과", "")
    assert _status(root, "CVE-0000-0002").short_without("EXCLUDED") == ("대표 결과 세트 밖", "")


def _excluded_detail(cve: str) -> tuple[str, str, str]:
    raw = json.loads((ROOT / "dataset/excluded_cases.json").read_text(encoding="utf-8"))
    case = next(c for c in raw["cases"] if c["cve"] == cve)
    return case["exclude_reason"], raw["reason_codes"][case["exclude_reason"]], case["detail"]


def _real(cve: str) -> data.Processing:
    return data.processing_status({e.cve_id: e for e in data.load_cve_list()}[cve])


def test_processing_real_final_demo_cases() -> None:
    """final-demo §2 4건 + CVE-2025-48549 (main 실제 값. 보류 사유는 inventory 원본에서 직접 만든 문구와 비교)."""
    code, text, detail = _excluded_detail("CVE-2023-40091")
    assert (code, text) == ("NATIVE_CODE", "C/C++ 네이티브 수정")
    assert _real("CVE-2023-40091").text == f"제외 — NATIVE_CODE (C/C++ 네이티브 수정) · {detail}"
    code, text, detail = _excluded_detail("CVE-2023-21029")
    assert code == "NO_PUBLIC_COMMIT"
    assert _real("CVE-2023-21029").text == f"제외 — NO_PUBLIC_COMMIT ({text}) · {detail}"
    assert _real("CVE-2023-21244").text == _raw_hold_text("CVE-2023-21244")
    assert _real("CVE-2021-0327").text == "범위(2023~2025) 밖 참고용"
    code, text, detail = _excluded_detail("CVE-2025-48549")
    p = _real("CVE-2025-48549")
    assert p.text == f"{_raw_hold_text('CVE-2025-48549')} / 제외 — {code} ({text}) · {detail}"
    # CVE-2025-0086: READY 지만 대표 결과 세트 밖 (PR #57 Q1)
    assert _real("CVE-2025-0086").text == data.OUTSIDE_SET_TEXT and not _real("CVE-2025-0086").representative


@pytest.mark.parametrize("cve", OFFICIAL)
def test_processing_real_representative(cve: str) -> None:
    assert _real(cve).representative and _real(cve).text == "대표 결과"


# ----------------------------------------------------------------- 범위 밖 사유별 건수 · 보고서 파일


def test_scope_reasons_real_excluded() -> None:
    """main 실제 값. 제외 사유는 excluded_cases.json, 보류 사유는 cve_inventory.json 원본에서 직접 센 값과 비교."""
    from collections import Counter
    r = data.scope_reasons()
    excl = Counter(c["exclude_reason"] for c in _raw("excluded_cases.json")["cases"])
    assert [(x.code, x.count) for x in r.excluded] == sorted(excl.items(), key=lambda kv: (-kv[1], kv[0]))
    native = r.excluded[0]
    assert native.text == "C/C++ 네이티브 수정"
    assert len(native.notes) == 1 and native.notes[0].startswith("CVE-2025-48549: ") and "부분 제외" in native.notes[0]
    assert r.excluded[1].notes == []
    # #57 병합 후: hold_reasons 코드별 기록 수 = inventory 원본에서 직접 센 값, 설명은 hold_reason_codes
    codes = _raw("cve_inventory.json")["hold_reason_codes"]
    assert r.hold is not None
    assert [(x.code, x.count) for x in r.hold] == _raw_hold_counts()
    assert all(x.text == codes[x.code] for x in r.hold)


def test_scope_reasons_hold_from_pr57_format(tmp_path: Path) -> None:
    """PR #57 형식: case 의 코드 list + 최상위 hold_reason_codes. 값은 가짜."""
    root = _fake_repo(
        tmp_path,
        [_inv("CVE-0000-0001", "NEEDS_WORK", hold_reasons=["FAKE_A"]),
         _inv("CVE-0000-0002", "NEEDS_WORK", hold_reasons=["FAKE_B", "FAKE_A"]),
         _inv("CVE-0000-0003", "HISTORICAL", hold_reasons=["FAKE_C"]),
         _inv("CVE-0000-0004", "READY")],
        [{"cve": "CVE-0000-0005", "exclude_reason": "FAKE_CODE", "detail": "d"}],
        inventory_extra={"hold_reason_codes": {"FAKE_A": "설명 A", "FAKE_B": "설명 B"}},
    )
    r = data.scope_reasons(root)
    assert [(x.code, x.text, x.count) for x in r.hold] == [
        ("FAKE_A", "설명 A", 2), ("FAKE_B", "설명 B", 1), ("FAKE_C", "", 1)]
    assert [(x.code, x.text, x.count) for x in r.excluded] == [("FAKE_CODE", "가짜 설명", 1)]


def test_scope_reasons_hold_key_absent(tmp_path: Path) -> None:
    root = _fake_repo(tmp_path, [_inv("CVE-0000-0001", "NEEDS_WORK")])
    r = data.scope_reasons(root)
    assert r.hold is None and r.excluded == []


def test_report_files_only_existing(tmp_path: Path) -> None:
    assert data.report_files("CVE-X", root=tmp_path, local_output=False) == []
    folder = tmp_path / "examples/output/CVE-X"
    folder.mkdir(parents=True)
    (folder / "report.md").write_text("# r", encoding="utf-8")
    (folder / "report.html").write_bytes(b"<p>r</p>")
    assert data.report_files("CVE-X", root=tmp_path, local_output=False) == [
        ("report.md", "# r".encode()), ("report.html", b"<p>r</p>")]


# ----------------------------------------------------------------- 최신 Android 패치 반영 (latest_check.json) · 스캔 기준


def _latest(verdict: str, checked_in: str = "same_method", line: int = 12) -> dict:
    """가짜 latest_check.json (scripts/check_latest_patch.py 모양). 값은 가짜."""
    added = {"kind": "guard", "expected": "enforceX", "found": "enforceX(a)", "line": line,
             "checked_in": checked_in, "delegate": "Svc.inner(int)" if checked_in == "delegate_1hop" else None}
    return {"cve_id": "CVE-0000-0001", "aosp_revision": "abcdef0123456789", "verdict": verdict,
            "checks": [] if verdict == "미반영 의심" else
            [{"file": "svc/Svc.java", "method": "Svc.target(int)", "method_found": True, "source": "git_object",
              "added_code": added}],
            "rule_hits_at_original": 0, "change_id": "Ifake", "notes": [], "generated_by": "scripts/check_latest_patch.py"}


def _write_latest(root: Path, cve: str, value: dict, folder: str = "examples/output") -> None:
    (root / folder / cve).mkdir(parents=True, exist_ok=True)
    (root / folder / cve / "latest_check.json").write_text(json.dumps(value, ensure_ascii=False), encoding="utf-8")


TARGET = data.ScanTarget(branch="android99-fake-release", commit="abcdef0123456789")


def test_latest_summary_patched_same_method() -> None:
    text, help_text = data.latest_summary(_latest("반영됨"), TARGET)
    assert text == "Android 99 (abcdef01): 반영됨 · 근거 Svc.java:12"
    assert data.LATEST_METHOD_HELP in help_text and "source git_object" in help_text and "12줄 (같은 메서드)" in help_text
    assert data.checked_in_text(_latest("반영됨")) == "같은 메서드"


def test_latest_summary_delegate() -> None:
    text, help_text = data.latest_summary(_latest("반영됨", "delegate_1hop", 40), TARGET)
    assert text == "Android 99 (abcdef01): 반영됨 · 근거 Svc.java:40 · 위임된 메서드에서 확인"
    assert "위임된 메서드 (1단계)) Svc.inner(int)" in help_text
    assert data.checked_in_text(_latest("반영됨", "delegate_1hop")) == "위임된 메서드 (1단계)"


def test_latest_summary_suspect_has_no_location() -> None:
    """미반영 의심: 파일에 checks 가 남아 있어도 화면 문구·ⓘ 에 위치·줄·원문을 내지 않는다 (L5)."""
    leaky = _latest("반영됨")
    leaky["verdict"] = "미반영 의심"
    text, help_text = data.latest_summary(leaky, TARGET)
    assert text == "Android 99 (abcdef01): 미반영 의심 (L5, 팀 확인 중)"
    assert help_text == data.LATEST_METHOD_HELP
    assert "Svc" not in text + help_text and "12" not in text
    assert data.checked_in_text(leaky) == "–"


def test_latest_summary_suspect_all_fp(monkeypatch: pytest.MonkeyPatch) -> None:
    """미반영 의심이어도 후보를 모두 fp 로 확인했으면 L5 문구 대신 '모두 fp' 로 보인다. 하나라도 fp 가 아니면 그대로."""
    leaky = _latest("반영됨")
    leaky.update(verdict="미반영 의심", cve_id="CVE-0000-0001")
    monkeypatch.setattr(data, "load_candidates", lambda cve, *a, **k: [{}, {}, {}])
    monkeypatch.setattr(data, "load_labels", lambda *a, **k: None)
    monkeypatch.setattr(data, "candidate_label", lambda c, doc: "fp")
    text, help_text = data.latest_summary(leaky, TARGET)
    assert text == "Android 99 (abcdef01): 원래 패치 코드 없음 · 후보 3건 모두 fp (다른 검사로 막힘)"
    assert data.SUSPECT_FP_HELP in help_text and "Svc" not in text + help_text
    labels = iter(["fp", "hold", "fp"])
    monkeypatch.setattr(data, "candidate_label", lambda c, doc: next(labels))
    assert data.latest_summary(leaky, TARGET)[0] == "Android 99 (abcdef01): 미반영 의심 (L5, 팀 확인 중)"
    monkeypatch.setattr(data, "load_candidates", lambda cve, *a, **k: [])
    assert data.suspect_all_fp("CVE-0000-0001") == 0


def test_latest_summary_no_file() -> None:
    text, help_text = data.latest_summary(None, TARGET)
    assert text == "Android 99 (abcdef01): 확인 안 함 (대표 결과 5건만)" and help_text == ""


def test_load_latest_check_and_list(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    assert data.load_latest_check("CVE-0000-0001", root=tmp_path) is None
    _write_latest(tmp_path, "CVE-0000-0002", _latest("반영됨"))
    _write_latest(tmp_path, "CVE-0000-0001", _latest("미반영 의심"))
    _write_latest(tmp_path, "CVE-0000-0001", _latest("불일치"), folder="output")   # 로컬 output/ 은 켰을 때만
    assert data.load_latest_check("CVE-0000-0001", root=tmp_path)["verdict"] == "미반영 의심"
    assert data.load_latest_check("CVE-0000-0001", root=tmp_path, local_output=True)["verdict"] == "불일치"
    assert list(data.load_latest_checks(root=tmp_path)) == ["CVE-0000-0001", "CVE-0000-0002"]


def test_scan_target_real_file() -> None:
    """dataset/aosp_target.md '고정 값' 표에서 읽음 (기대값도 같은 파일 원문에서)."""
    import re
    text = (ROOT / "dataset/aosp_target.md").read_text(encoding="utf-8")
    branch = re.search(r"^\| 실제 브랜치 \| `([^`]+)`", text, re.M).group(1)
    commit = re.search(r"^\| \*\*커밋\*\* \| \*\*`([^`]+)`", text, re.M).group(1)
    t = data.load_scan_target()
    assert (t.branch, t.commit) == (branch, commit)
    assert t.name == "Android " + re.match(r"android(\d+)", branch).group(1)


def _scan_repo(tmp_path: Path, whole_rev: str, cve_rev: str | None) -> Path:
    (tmp_path / "dataset").mkdir()
    (tmp_path / "dataset/aosp_target.md").write_text(
        "| 항목 | 값 |\n| --- | --- |\n| 실제 브랜치 | `android99-fake-release` (가짜) |\n"
        "| **커밋** | **`abcdef0123456789`** |\n", encoding="utf-8")
    out = tmp_path / "examples/output"
    out.mkdir(parents=True)
    (out / "candidates.json").write_text(json.dumps({"aosp_revision": whole_rev, "candidates": []}), encoding="utf-8")
    if cve_rev is not None:
        (out / "CVE-0000-0001").mkdir()
        (out / "CVE-0000-0001/candidates.json").write_text(json.dumps({"aosp_revision": cve_rev, "candidates": []}),
                                                          encoding="utf-8")
    return tmp_path


def test_scan_basis_matches(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    root = _scan_repo(tmp_path, "abcdef0123456789", "abcdef0123456789")
    b = data.scan_basis("CVE-0000-0001", root=root)
    assert b.text == "스캔 기준: Android 99 (android99-fake-release@abcdef01)" and b.warnings == []
    assert data.scan_basis(None, root=root).warnings == []


def test_scan_basis_warns_on_mismatch(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    root = _scan_repo(tmp_path, "abcdef0123456789", "1111111122222222")
    b = data.scan_basis("CVE-0000-0001", root=root)
    assert b.text == "스캔 기준: Android 99 (android99-fake-release@11111111)"   # 선택한 CVE 의 candidates.json 값
    assert len(b.warnings) == 2
    assert "candidates.json 끼리 aosp_revision 이 다름" in b.warnings[0]
    assert "dataset/aosp_target.md 커밋(abcdef01) 과 다름" in b.warnings[1]


def test_patch_title(tmp_path: Path) -> None:
    root = _inventory_with_advisory(tmp_path, "CVE-2023-40105", {"affected_versions": ["98", "99"]})
    entry = {e.cve_id: e for e in data.load_cve_list(root=root)}["CVE-2023-40105"]
    assert data.patch_title(entry, {"committed_at": "2001-02-03T04:05:06+00:00"}) == "원래 패치 (2001-02, 영향 버전 98, 99)"
    assert data.patch_title(entry, None) == "원래 패치 (–, 영향 버전 98, 99)"


# ----------------------------------------------------------------- 라벨 · 비공개 후보 (L5, PR #79 형식)

LABELS_DOC = {
    "labelers": {"A": "가짜 1차 라벨러", "B": "미정"},
    "fp_reasons": {"FAKE_FP": "가짜 fp 사유 설명"},
    "disclosure": "가짜 공개 기준 문구",
    "labels": {
        "CVE-0:fp1": {"label": "fp", "fp_reason": "FAKE_FP", "note": "fp 근거", "labeler": "A", "verified": "v"},
        "CVE-0:tp1": {"label": "tp", "fp_reason": None, "note": "tp 근거", "labeler": "A", "verified": "v"},
        "CVE-0:hold1": {"label": "hold", "fp_reason": None, "note": "hold 근거", "labeler": "A", "verified": "v"},
        # PR #79 마스킹 후 모양: 키는 masked id, 위치성 값은 "(비공개: L5)"
        "CVE-0:masked-1": {"label": "tp", "fp_reason": None, "note": "(비공개: L5)", "labeler": "A",
                           "verified": "(비공개: L5)", "legacy_id": "(비공개: L5)"},
    },
}


def _cand_l5(cid: str, file: str = "svc/Fake.java", masked: bool = False) -> dict:
    ref = {"file": file, "start_line": None if masked else 7, "method": "(비공개: L5)" if masked else "doFake(int)",
           "snippet": "(비공개: L5)" if masked else "fake()"}
    c = {"id": cid, "cve_id": "CVE-0", "location": dict(ref), "matched": {"sink": dict(ref)},
         "missing_guard": "PERMISSION", "score": 0.0, "label": "unreviewed"}
    if masked:
        c["masked"] = True
    return c


@pytest.mark.parametrize("cid, label, private", [
    ("CVE-0:fp1", "fp", False),
    ("CVE-0:tp1", "tp", True),
    ("CVE-0:hold1", "hold", True),
    ("CVE-0:nolabel", "unreviewed", True),     # labels 에 없음 → candidates.json label, 비공개
])
def test_candidate_row_l5_before_pr79(cid: str, label: str, private: bool) -> None:
    """#79 병합 전 모양(원본 위치 그대로)."""
    c = _cand_l5(cid)
    row = data.candidate_row(c, LABELS_DOC)
    assert data.is_private(c, LABELS_DOC) is private
    assert row["라벨"] == label
    assert row["fp 사유"] == ("FAKE_FP" if label == "fp" else "")
    if private:
        assert (row["서비스"], row["메서드"], row["Sink"]) == (data.PRIVATE_TEXT,) * 3
        assert "Fake" not in json.dumps(row, ensure_ascii=False)
        assert data.label_detail(c, LABELS_DOC) is None             # note·verified 도 비공개
        assert row["누락 Guard"] == "PERMISSION"                     # 위치가 아닌 값은 보임
    else:
        assert (row["메서드"], row["Sink"]) == ("doFake(int)", "svc/Fake.java:7")
        assert data.label_detail(c, LABELS_DOC) == {"note": "fp 근거", "verified": "v", "labeler": "A"}


def test_candidate_row_l5_after_pr79() -> None:
    """#79 병합 후 모양: id 는 masked-N, labels 키도 masked id 로 그대로 대응, 값은 '(비공개: L5)'."""
    c = _cand_l5("CVE-0:masked-1", file="(비공개: L5)", masked=True)
    row = data.candidate_row(c, LABELS_DOC)
    assert row["라벨"] == "tp"                                      # masked id 로 labels 를 찾음
    assert (row["서비스"], row["메서드"], row["Sink"]) == (data.PRIVATE_TEXT,) * 3
    assert "(비공개: L5)" not in json.dumps(row, ensure_ascii=False)   # 화면 표기는 PRIVATE_TEXT 하나로
    assert data.label_detail(c, LABELS_DOC) is None
    # 라벨이 fp 로 잘못 붙어 있어도 이미 마스킹된 후보는 비공개
    assert data.is_private(c, {"labels": {"CVE-0:masked-1": {"label": "fp"}}})


def test_labels_notes_and_help() -> None:
    assert data.labels_note(LABELS_DOC) == "- 공개 기준: 가짜 공개 기준 문구\n- 라벨러 A: 가짜 1차 라벨러 · B: 미정"
    assert data.fp_reason_help(LABELS_DOC) == "- **FAKE_FP**: 가짜 fp 사유 설명"


def test_load_labels(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    assert data.load_labels(root=tmp_path) is None
    (tmp_path / "examples/output").mkdir(parents=True)
    (tmp_path / "examples/output/labels.json").write_text(json.dumps(LABELS_DOC), encoding="utf-8")
    assert data.load_labels(root=tmp_path)["disclosure"] == "가짜 공개 기준 문구"


def test_real_labels_match_candidate_ids() -> None:
    """실제 파일: 대표 5건 후보 id 가 모두 labels 키에 있고, fp 가 아닌 후보는 비공개 (기대값은 labels.json 에서)."""
    labels_doc = data.load_labels()
    for cve in OFFICIAL:
        for c in data.load_candidates(cve) or []:
            lab = labels_doc["labels"][c["id"]]["label"]
            row = data.candidate_row(c, labels_doc)
            assert row["라벨"] == lab
            assert (row["메서드"] == data.PRIVATE_TEXT) is data.is_private(c, labels_doc)
            assert data.is_private(c, labels_doc) is (lab != "fp" or ":masked-" in c["id"])


# ----------------------------------------------------------------- 후보 평가 (evaluation.json) · 라벨 수

FAKE_EVAL = {   # evaluation.json 모양만 따른 가짜 값
    "aosp_revision": "abcdef0123456789", "revision_matches": True,
    "rule_validity": {"rules_scanned": 3, "rules_pass": 2, "inventory_total": 9,
                      "inventory_status": {"READY": 3, "NEEDS_WORK": 6}, "target_non_historical": 9,
                      "adoption_rate_ready": 0.6667, "adoption_rate_target": 0.2222},
    "scan": [{"cve": "CVE-0", "template_id": "perm_guard", "files_in_scope": 100, "files_parsed": 7, "candidates": 4}],
    "accuracy": {"all": {"candidates": 4, "tp": 1, "fp": 2, "hold": 1, "unreviewed": 0, "precision": 0.3333,
                         "fp_rate": 0.6667},
                 "track_A_B": {"candidates": 4, "tp": 1, "fp": 2, "hold": 1, "unreviewed": 0, "precision": 0.3333,
                               "fp_rate": 0.6667},
                 "tracks": {"A": {"candidates": 4, "tp": 1, "fp": 2, "hold": 1, "unreviewed": 0,
                                  "precision": None, "fp_rate": 0.6667}}},
    "fp_reasons": {"A": {"FAKE_FP": 2}, "all": {"FAKE_FP": 2, "OTHER_FP": 1}, "B": {"OTHER_FP": 1}},
    "fp_reason_desc": {"FAKE_FP": "가짜 설명"},
    "labelers": {"A": "가짜", "B": "미정"}, "kappa": None, "unlabeled": [],
}


def test_load_evaluation_prefers_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    assert data.load_evaluation(root=tmp_path) is None
    (tmp_path / "examples/output/evaluation").mkdir(parents=True)
    (tmp_path / "examples/output/evaluation/evaluation.json").write_text(json.dumps(FAKE_EVAL), encoding="utf-8")
    assert data.load_evaluation(root=tmp_path)["rule_validity"]["rules_pass"] == 2


def test_evaluation_rows_use_file_values_only() -> None:
    assert data.scan_rows(FAKE_EVAL) == [{"CVE": "CVE-0", "템플릿": "perm_guard", "파싱": 7, "범위": 100, "후보": 4}]
    rows = data.accuracy_rows(FAKE_EVAL)
    assert [r["구분"] for r in rows] == ["전체", "Track A+B (주 지표)", "Track A"]
    assert rows[1] == {"구분": "Track A+B (주 지표)", "후보": 4, "tp": 1, "fp": 2, "hold": 1, "미검토": 0,
                       "Precision": "33.3%", "오탐률": "66.7%"}
    assert rows[2]["Precision"] == "–"            # 파일에 None 이면 계산하지 않고 '–'
    assert data.fp_reason_rows(FAKE_EVAL) == [
        {"사유": "FAKE_FP", "전체": 2, "Track A": 2, "Track B": None, "설명": "가짜 설명"},
        {"사유": "OTHER_FP", "전체": 1, "Track A": None, "Track B": 1, "설명": ""},
    ]
    assert data.pct(None) == "–" and data.pct(1.0) == "100.0%"


def test_label_counts() -> None:
    cands = [_cand_l5("CVE-0:fp1"), _cand_l5("CVE-0:tp1"), _cand_l5("CVE-0:hold1"), _cand_l5("CVE-0:none")]
    assert data.label_counts(cands, LABELS_DOC) == {"fp": 1, "tp": 1, "hold": 1, "unreviewed": 1}
    assert data.label_counts([], LABELS_DOC) == {}
    assert data.label_counts(None, LABELS_DOC) is None


# ----------------------------------------------------------------- 서비스 칸 · 후보 상세 (Step 6)


@pytest.mark.parametrize("file, want", [
    ("services/core/java/com/android/server/wm/WindowManagerService.java", "wm"),
    ("services/core/java/com/android/server/media/MediaSessionService.java", "media"),
    ("services/autofill/java/com/android/server/autofill/ui/SaveUi.java", "autofill"),
    ("services/core/java/com/android/server/Fake.java", "services/core/java/com/android/server/Fake.java"),
    ("core/java/android/hardware/usb/UsbInterface.java", "core/java/android/hardware/usb/UsbInterface.java"),
    ("", ""),
])
def test_service_name(file: str, want: str) -> None:
    assert data.service_name(file) == want


def test_candidate_detail_public_and_private() -> None:
    fp = _cand_l5("CVE-0:fp1")
    fp["reason"] = "가짜 reason"
    fp["location"]["revision"] = "abcdef0123456789"
    fp["location"]["side"] = "aosp"
    rows = dict(data.candidate_detail(fp, LABELS_DOC))
    assert rows["위치"] == "svc/Fake.java:7"
    assert rows["줄 기준"] == "줄 번호: 스캔 대상 코드 기준 (side aosp, revision abcdef01)"
    assert (rows["snippet"], rows["missing_guard"], rows["reason"]) == ("fake()", "PERMISSION", "가짜 reason")
    assert (rows["라벨 note"], rows["verified"]) == ("fp 근거", "v")
    assert rows["도달성"] == data.REACH_DETAIL_NONE
    # 비공개(tp·hold·라벨 없음·마스킹)는 None → 화면은 한 줄만
    for cid in ("CVE-0:tp1", "CVE-0:hold1", "CVE-0:nolabel"):
        assert data.candidate_detail(_cand_l5(cid), LABELS_DOC) is None
    assert data.candidate_detail(_cand_l5("CVE-0:masked-1", file="(비공개: L5)", masked=True), LABELS_DOC) is None


def test_candidate_detail_reachability_from_file() -> None:
    c = _cand_l5("CVE-0:fp1")
    c["reachability"] = "partial"
    assert dict(data.candidate_detail(c, LABELS_DOC))["도달성"] == "partial"


# ----------------------------------------------------------------- M9 공개용 보고서 (examples/output/report)


def _write_report(root: Path, public: bool | None, names=("report_public.md", "report_public.json")) -> None:
    folder = root / "examples/output/report"
    folder.mkdir(parents=True, exist_ok=True)
    (folder / names[0]).write_text("# 가짜 보고서\n", encoding="utf-8")
    summary = {} if public is None else {"public": public}
    (folder / names[1]).write_text(json.dumps({"summary": summary, "rules": [{}, {}]}), encoding="utf-8")


def test_public_report_missing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    rep = data.load_public_report(root=tmp_path)
    assert rep.status == "missing" and rep.files == [] and rep.markdown == ""


@pytest.mark.parametrize("public", [False, None])
def test_public_report_not_public(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, public) -> None:
    """summary.public 이 true 가 아니면(false·키 없음) 내용·파일을 넘기지 않는다."""
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    _write_report(tmp_path, public)
    rep = data.load_public_report(root=tmp_path)
    assert rep.status == "not_public" and rep.files == [] and rep.markdown == ""


def test_public_report_ok(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    _write_report(tmp_path, True)
    rep = data.load_public_report(root=tmp_path)
    assert rep.status == "ok" and rep.md_name == "report_public.md" and rep.cve_count == 2
    assert rep.markdown == "# 가짜 보고서\n"
    assert [n for n, _ in rep.files] == ["report_public.md", "report_public.json"]


def test_public_report_plain_names(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """report.md/report.json 이름이어도 summary.public 이 true 면 쓴다."""
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    _write_report(tmp_path, True, names=("report.md", "report.json"))
    assert data.load_public_report(root=tmp_path).md_name == "report.md"


def test_public_report_real_has_no_private_values() -> None:
    """실제 examples/output/report: 내려받는 두 파일에 비공개 후보 값이 없음 (값은 labels·candidates 에서, 출력은 개수만)."""
    rep = data.load_public_report()
    assert rep.status == "ok"                                   # examples/output/report 는 저장소에 있음
    labels = data.load_labels()["labels"]
    top = json.loads((ROOT / "examples/output/candidates.json").read_text(encoding="utf-8"))["candidates"]
    mask = "(비공개: L5)"   # #79 마스킹 값: 원본이 아니므로 비교하지 않음
    secret = set()
    for c in top:
        if labels.get(c["id"], {}).get("label") == "fp":
            continue
        if ":masked-" not in c["id"]:
            secret.add(c["id"])                                    # 원본 후보 id (#84 나연 리뷰)
        if c.get("file") and c["file"] != mask:
            secret.add(f"{c['file']}:{c['line']}")
        if c.get("snippet") and c["snippet"] != mask:
            secret.add(c["snippet"])
        note = labels.get(c["id"], {}).get("note")
        if note and note != mask:
            secret.add(note)
    text = "\n".join(b.decode("utf-8") for _, b in rep.files)
    leaked = sum(1 for s in secret if s in text)
    if leaked:
        pytest.fail(f"공개용 보고서에 비공개 값 {leaked}개", pytrace=False)


def test_candidate_row_score_dash_when_not_ranked() -> None:
    """candidates.json(M6) 만 있으면 점수는 SCORE_NONE, ranked 이면 파일 값 그대로 (#93)."""
    c = {"id": "X:1", "score": 0.0, "location": {"file": "a/B.java", "method": "m()"}}
    assert data.candidate_row(c, None, ranked=False)["점수"] == data.SCORE_NONE == "–"
    assert data.candidate_row(c, None, ranked=True)["점수"] == 0.0


def test_score_dash_when_source_unknown() -> None:
    """source 를 모르는 그냥 dict 는 '순위 없음' 으로 본다 → 점수 '–' (#94 리뷰: 모를 때는 '–' 가 기본)."""
    c = {"id": "X:1", "score": 0.7, "location": {"file": "a/B.java", "method": "m()"}}
    assert not data.is_ranked(c)
    assert data.candidate_row(c)["점수"] == data.SCORE_NONE
    assert data.candidate_row(data.LoadedCandidate(c))["점수"] == data.SCORE_NONE   # source 안 붙인 LoadedCandidate


def _loaded(c: dict, source: str) -> data.LoadedCandidate:
    out = data.LoadedCandidate(c)
    out.source = source
    return out


def test_score_from_ranked_file_kept() -> None:
    """LoadedCandidate(source=RANKED_FILE) 이고 score 가 있으면 파일 score 그대로."""
    c = _loaded({"id": "X:1", "score": 0.7}, data.RANKED_FILE)
    assert data.is_ranked(c)
    assert data.candidate_row(c)["점수"] == 0.7


def test_score_dash_from_candidates_file() -> None:
    """LoadedCandidate(source=candidates.json, M6) → 점수 '–'."""
    c = _loaded({"id": "X:1", "score": 0.7}, "candidates.json")
    assert data.CANDIDATE_FILES[1] == "candidates.json"
    assert not data.is_ranked(c)
    assert data.candidate_row(c)["점수"] == data.SCORE_NONE


def test_candidates_source(tmp_path: Path) -> None:
    folder = tmp_path / "examples/output/CVE-0"
    folder.mkdir(parents=True)
    assert data.candidates_source("CVE-0", tmp_path) is None
    (folder / "candidates.json").write_text('{"candidates": []}', encoding="utf-8")
    assert data.candidates_source("CVE-0", tmp_path) == "candidates.json"
    (folder / "ranked_candidates.json").write_text('{"candidates": []}', encoding="utf-8")
    assert data.candidates_source("CVE-0", tmp_path) == data.RANKED_FILE == "ranked_candidates.json"


def test_label_criteria_from_doc(tmp_path: Path) -> None:
    """docs/limitations.md 기준표 절의 표 줄만 그대로. 절이 없으면 None."""
    real = data.label_criteria()
    doc = (data.REPO_ROOT / "docs/limitations.md").read_text(encoding="utf-8")
    assert real and all(line in doc.splitlines() for line in real.splitlines())
    assert [line.split("|")[1].strip() for line in real.splitlines()[2:]] == ["`tp`", "`fp`", "`hold`"]
    (tmp_path / "docs").mkdir()
    (tmp_path / "docs/limitations.md").write_text("# 없음\n", encoding="utf-8")
    assert data.label_criteria(tmp_path) is None


def test_candidate_row_infers_ranking_from_loaded_file() -> None:
    """ranked 인자 없이 불러도(웹 판 api.py) load_candidates 가 읽은 파일로 점수 '–' 를 고른다."""
    cands = data.load_candidates("CVE-2023-40094")
    assert data.candidates_source("CVE-2023-40094") == "candidates.json"
    assert {data.candidate_row(c)["점수"] for c in cands} == {data.SCORE_NONE}
    assert all(c.source == "candidates.json" for c in cands)
    raw = json.loads((data.REPO_ROOT / "examples/output/CVE-2023-40094/candidates.json").read_text(encoding="utf-8"))
    assert cands == raw["candidates"] and all(set(c) == set(r) for c, r in zip(cands, raw["candidates"]))   # 내용은 파일 그대로
    import pickle
    assert pickle.loads(pickle.dumps(cands[0])).source == "candidates.json"   # st.cache_data 를 거쳐도 유지
