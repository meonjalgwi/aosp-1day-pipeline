from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

st = pytest.importorskip("streamlit")
st_testing = pytest.importorskip("streamlit.testing.v1")
AppTest = st_testing.AppTest

from aosp1day.dashboard import data  # noqa: E402  (streamlit 이 있을 때만 import)

ROOT = Path(__file__).resolve().parents[1]
APP = ROOT / "aosp1day" / "dashboard" / "app.py"
PAGES = {
    "views/overview.py": "개요",
    "views/patterns.py": "취약 패턴",
    "views/rules.py": "탐지 규칙",
    "views/candidates.py": "변종 후보",
    "views/report.py": "보고서",
}
CVES = [
    "CVE-2023-40105",   # READY · GUARD_ADDITION (기본)
    "CVE-2023-40111",   # READY · PRECONDITION_ADDITION, ③ 상한 미정
    "CVE-2023-40109",   # READY · API_REPLACEMENT
    "CVE-2023-40091",   # EXCLUDED · NATIVE_CODE (패턴·규칙 없음)
    "CVE-2025-48549",   # NEEDS_WORK / EXCLUDED 충돌
    "CVE-2021-0327",    # HISTORICAL
]


def _raw(name: str, root: Path = ROOT) -> dict:
    """dataset/ 원본 JSON. 기대값은 화면 코드가 아니라 이 파일에서 직접 계산한다 (데이터가 바뀌어도 덜 깨지게)."""
    return json.loads((root / "dataset" / name).read_text(encoding="utf-8"))


def _raw_hold_text(cve: str) -> str:
    """inventory 원본의 hold_reasons + hold_reason_codes 로 만든 '보류 — 코드 (설명), …' 문구."""
    inv = _raw("cve_inventory.json")
    case = next(c for c in inv["cases"] if c["patch"]["cve"] == cve)
    return "보류 — " + ", ".join(f"{c} ({inv['hold_reason_codes'][c]})" for c in case["hold_reasons"])


def _run(page: str, cve: str | None = None, viewport: int | None = None) -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=30)
    if cve:
        at.session_state["cve_id"] = cve
    if viewport:
        at.session_state["viewport_h"] = viewport   # AppTest 에서는 JS(창 높이 부품)가 돌지 않아 직접 넣음
    at.run()
    if page != "views/overview.py":
        at.switch_page(page)
        at.run()
    return at


@pytest.mark.parametrize("page", list(PAGES))
def test_page_renders_without_exception(page: str) -> None:
    at = _run(page)
    assert not at.exception, [e.value for e in at.exception]
    assert any(PAGES[page] in md.value for md in at.markdown)


@pytest.mark.parametrize("cve", CVES)
@pytest.mark.parametrize("page", list(PAGES))
def test_pages_for_each_kind_of_cve(page: str, cve: str) -> None:
    at = _run(page, cve)
    assert not at.exception, [e.value for e in at.exception]
    assert any(cve in c.value for c in at.caption)


def test_default_cve_and_conflict_warning() -> None:
    at = _run("views/overview.py")
    assert at.session_state["cve_id"] == "CVE-2023-40105"
    assert not any("상태 충돌" in md.value for md in at.markdown)

    at = _run("views/overview.py", "CVE-2025-48549")
    notes = [md.value for md in at.markdown if "상태 충돌" in md.value]
    assert len(notes) == 1
    help_text = next(md.help for md in at.markdown if "상태 충돌" in md.value)
    assert "NEEDS_WORK" in help_text and "EXCLUDED" in help_text and "NATIVE_CODE" in help_text


def test_status_filter_shows_17_cves() -> None:
    """서로 다른 CVE 17개 기준. 48549 는 NEEDS_WORK·EXCLUDED 양쪽 칩에 한 번씩 센다. 칩 숫자는 원본 파일에서 직접 센다."""
    from collections import Counter
    inv, excl = _raw("cve_inventory.json")["cases"], _raw("excluded_cases.json")["cases"]
    counts = Counter(c["patch"]["support_status"] for c in inv)
    counts["EXCLUDED"] += len(excl)
    total = len({c["patch"]["cve"] for c in inv} | {c["cve"] for c in excl})
    at = _run("views/overview.py")
    seg = at.get("button_group")[0]
    assert [o.content for o in seg.proto.options] == [f"전체 {total}"] + [
        f"{s} {counts[s]}" for s in ("READY", "NEEDS_WORK", "HISTORICAL", "EXCLUDED")
    ]
    assert any(f"CVE {total}개" in c.value for c in at.caption)


def test_picking_cve_in_popover_updates_selection() -> None:
    at = _run("views/overview.py")
    radio = at.radio[0]
    radio.set_value("CVE-2023-40109").run()
    assert not at.exception
    assert at.session_state["cve_id"] == "CVE-2023-40109"
    assert any("CVE-2023-40109" in c.value for c in at.caption)


# ----------------------------------------------------------------- 개요: 패치 정보 탭


INFO_LABELS = ["컴포넌트", "취약 메서드", "유형", "영향 버전", "검사 분류", "공지", "취약점 종류", "심각도"]
ADVISORY_NOTE = "advisory 없음"


@pytest.fixture
def tmp_repo(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """dataset/ 만 복사한 가짜 리포 루트. repo 에는 아무것도 만들지 않는다."""
    shutil.copytree(ROOT / "dataset", tmp_path / "dataset")
    monkeypatch.setattr(data, "REPO_ROOT", tmp_path)
    st.cache_data.clear()
    yield tmp_path
    st.cache_data.clear()


def _set_advisory(root: Path, cve: str, advisory: dict | None) -> None:
    path = root / "dataset/cve_inventory.json"
    inv = json.loads(path.read_text(encoding="utf-8"))
    for case in inv["cases"]:
        case.pop("advisory", None)
        if advisory is not None and case["patch"]["cve"] == cve:
            case["advisory"] = advisory
    path.write_text(json.dumps(inv, ensure_ascii=False), encoding="utf-8")


def _info_cells(at: AppTest) -> dict[str, tuple[str, str | None]]:
    """정보 칸 이름 → (값 markdown, 도움말).

    칸 이름은 caption 으로 순서대로 8개, 값은 페이지 머리(## …)·상태 충돌 안내·제외 상자 다음 markdown 8개.
    (숫자 카드는 st.metric 이라 markdown 에 없음)
    """
    labels = [c.value for c in at.caption if c.value in INFO_LABELS]
    assert labels == INFO_LABELS, [c.value for c in at.caption]
    md = [m for m in at.markdown
          if not m.value.startswith("## ") and "상태 충돌" not in m.value and "제외 사유" not in m.value]
    cells = md[: len(INFO_LABELS)]
    return {label: (m.value, m.help or None) for label, m in zip(INFO_LABELS, cells)}


def test_patch_info_without_advisory(tmp_repo: Path) -> None:
    _set_advisory(tmp_repo, "CVE-2023-40105", None)
    at = _run("views/overview.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert any(ADVISORY_NOTE in c.value for c in at.caption)
    cells = _info_cells(at)
    for label in ("컴포넌트", "영향 버전", "취약점 종류", "심각도"):
        assert cells[label][0] == "–", label
    assert cells["유형"][0] == "GUARD_ADDITION"
    assert cells["검사 분류"][0] == "UID_PACKAGE_BINDING"
    assert cells["공지"] == ("2023-11", None)
    assert "backupAgentCreated" in cells["취약 메서드"][0]


def test_patch_info_with_advisory(tmp_repo: Path) -> None:
    _set_advisory(
        tmp_repo,
        "CVE-2024-0037",
        {"bulletin": "2025-02-01", "component": "Framework", "type": "ID", "severity": "High",
         "affected_versions": ["12", "13"]},
    )
    at = _run("views/overview.py", "CVE-2024-0037")
    assert not at.exception, [e.value for e in at.exception]
    assert not any(ADVISORY_NOTE in c.value for c in at.caption)
    cells = _info_cells(at)
    assert cells["컴포넌트"][0] == "Framework"
    assert cells["영향 버전"][0] == "12, 13"
    assert cells["취약점 종류"][0] == "ID"
    assert cells["심각도"][0] == "High"
    value, help_text = cells["공지"]
    assert value == "2024-02"
    assert "CVE 레코드(NVD) 기준" in help_text and "ASB 공지 표 기준" in help_text
    # 가짜 advisory 에 retro_cutoff_at 이 없으면 회고 기준 줄도, 예전 '정리 중' 문구도 없음
    assert "회고 검증 기준" not in help_text and "정리 중" not in help_text


def test_patch_info_bulletin_help_real_0037() -> None:
    """실제 inventory: CVE-2024-0037 공지 ⓘ 에 두 bulletin 과 retro_cutoff_at·retro_cutoff_basis (파일 값 그대로)."""
    inv = _raw("cve_inventory.json")
    case = next(c for c in inv["cases"] if c["patch"]["cve"] == "CVE-2024-0037")
    adv = case["advisory"]
    at = _run("views/overview.py", "CVE-2024-0037")
    assert not at.exception, [e.value for e in at.exception]
    value, help_text = _info_cells(at)["공지"]
    assert value == case["bulletin"]
    assert f"**{case['bulletin']}**" in help_text and f"**{adv['bulletin']}**" in help_text
    assert f"- 회고 검증 기준: **{adv['retro_cutoff_at']}** — {adv['retro_cutoff_basis']}" in help_text
    assert "정리 중" not in help_text


def test_overview_placeholders() -> None:
    """숫자 카드 4개(st.metric), 회고 평가 요약은 실제 파일이 있으면 그 값 (대기 문구는 tmp 저장소 테스트에서).
    '화면 준비 중' 자리는 없음."""
    at = _run("views/overview.py")
    values = [m.value for m in at.markdown]
    assert "**숫자 카드**" not in values
    assert "**회고 평가 요약**" in values
    retro_path = ROOT / "evaluation/retro/result.json"
    if retro_path.is_file():
        s = json.loads(retro_path.read_text(encoding="utf-8"))["summary"]
        assert (f"일치 method {s['method_matches']} · file {s['file_matches']} (규칙 {len(s['rules'])}개 전체)"
                in [c.value for c in at.caption])
        assert data.RETRO_NONE not in " ".join(values)
    else:
        assert f":gray[:material/hourglass_empty: **{data.RETRO_NONE}**]" in values
    assert not any("카드 범위를 팀에 확인" in c.value for c in at.caption)
    assert [m.label for m in at.metric] == ["수정 유형", "규칙 판정", "변종 후보 수", "판정 진행률"]
    assert [t.label for t in at.tabs] == ["패치 정보", "diff"]


# ----------------------------------------------------------------- 개요: 제외 정보 (excluded_cases.json)


FAKE_EXCLUDED = {
    "cve": "CVE-0000-0001",
    "commit": "",
    "repository": "platform/test",
    "support_status": "EXCLUDED",
    "exclude_reason": "NATIVE_CODE",
    "detail": "테스트용 제외 설명",
}


def _add_excluded(root: Path, case: dict) -> None:
    path = root / "dataset/excluded_cases.json"
    exc = json.loads(path.read_text(encoding="utf-8"))
    exc["cases"].append(case)
    path.write_text(json.dumps(exc, ensure_ascii=False), encoding="utf-8")


def _add_inventory(root: Path, cve: str) -> None:
    path = root / "dataset/cve_inventory.json"
    inv = json.loads(path.read_text(encoding="utf-8"))
    inv["cases"].append({
        "patch": {"cve": cve, "commit": "", "repository": "platform/test", "changed_files": [],
                  "support_status": "NEEDS_WORK", "exclude_reason": ""},
        "pattern_type": "OTHER",
        "guard_type": "TEST_GUARD",
        "bulletin": "2099-01",
        "changed_methods": ["Test.method (modified)"],
    })
    path.write_text(json.dumps(inv, ensure_ascii=False), encoding="utf-8")


def _exclusion_md(at: AppTest) -> list[str]:
    return [m.value for m in at.markdown if "제외 사유" in m.value]


def test_patch_info_excluded_only(tmp_repo: Path) -> None:
    """excluded_cases.json 에만 있는 CVE: 제외 사유·설명 + inventory 칸은 모두 '–'."""
    _add_excluded(tmp_repo, FAKE_EXCLUDED)
    at = _run("views/overview.py", "CVE-0000-0001")
    assert not at.exception, [e.value for e in at.exception]
    lines = _exclusion_md(at)
    assert len(lines) == 1
    assert "NATIVE_CODE" in lines[0] and "C/C++ 네이티브 수정" in lines[0]
    assert "범위" not in lines[0]  # scope 없음
    assert any(c.value == "테스트용 제외 설명" for c in at.caption)
    cells = _info_cells(at)
    assert all(v == "–" for v, _ in cells.values()), cells


def test_patch_info_inventory_and_excluded(tmp_repo: Path) -> None:
    """두 파일에 다 있는 CVE: inventory 칸은 그대로 + 제외 정보(범위 포함)를 추가로 표시."""
    _add_inventory(tmp_repo, "CVE-0000-0002")
    _add_excluded(tmp_repo, {**FAKE_EXCLUDED, "cve": "CVE-0000-0002", "scope": "테스트 범위만 제외"})
    at = _run("views/overview.py", "CVE-0000-0002")
    assert not at.exception, [e.value for e in at.exception]
    lines = _exclusion_md(at)
    assert len(lines) == 1
    assert "NATIVE_CODE" in lines[0] and "테스트 범위만 제외" in lines[0]
    assert any(c.value == "테스트용 제외 설명" for c in at.caption)
    cells = _info_cells(at)
    assert cells["유형"][0] == "OTHER"
    assert cells["검사 분류"][0] == "TEST_GUARD"
    assert cells["공지"][0] == "2099-01"
    assert cells["취약 메서드"][0] == "Test.method (modified)"
    # 상태 충돌 표시도 그대로
    assert any("상태 충돌" in m.value for m in at.markdown)


def test_patch_info_no_exclusion_for_ready() -> None:
    at = _run("views/overview.py", "CVE-2023-40105")
    assert _exclusion_md(at) == []


# ----------------------------------------------------------------- 개요: diff 탭


FAKE_DIFF = "diff --git a/X.java b/X.java\n--- a/X.java\n+++ b/X.java\n@@ -1 +1 @@\n-old\n+new\n"


def _diff_note(at: AppTest) -> list[str]:
    return [c.value for c in at.caption if "patch.diff 가 있는 CVE 만 제공" in c.value]


def test_diff_tab_with_patch_diff(tmp_repo: Path) -> None:
    """tmp sources 에 patch.diff 가 있으면 원문 그대로 + 커밋·바뀐 파일 한 줄씩."""
    _add_inventory(tmp_repo, "CVE-0000-0002")
    path = tmp_repo / "dataset/cve_inventory.json"
    inv = json.loads(path.read_text(encoding="utf-8"))
    case = next(c for c in inv["cases"] if c["patch"]["cve"] == "CVE-0000-0002")
    case["patch"].update({"commit": "c" * 40, "parent_commit": "p" * 40, "changed_files": ["X.java"]})
    path.write_text(json.dumps(inv, ensure_ascii=False), encoding="utf-8")
    folder = tmp_repo / "sources/CVE-0000-0002"
    folder.mkdir(parents=True)
    (folder / "patch.diff").write_text(FAKE_DIFF, encoding="utf-8")

    at = _run("views/overview.py", "CVE-0000-0002")
    assert not at.exception, [e.value for e in at.exception]
    codes = [c for c in at.code if c.language == "diff"]
    # st.code 는 맨 앞·맨 끝 줄바꿈 1개만 떼어 낸다 (streamlit/elements/code.py). 줄 내용은 원문 그대로.
    assert len(codes) == 1 and codes[0].value == FAKE_DIFF.removesuffix("\n")
    assert codes[0].value.split("\n") == FAKE_DIFF.rstrip("\n").split("\n")
    captions = [c.value for c in at.caption]
    assert f"커밋 {'c' * 40} · 부모 커밋 {'p' * 40}" in captions
    assert "바뀐 파일 X.java" in captions
    assert _diff_note(at) == []


def test_diff_tab_without_patch_diff(tmp_repo: Path) -> None:
    """patch.diff 가 없으면 안내 + (있으면) 커밋 해시만. URL 없음."""
    _add_excluded(tmp_repo, {**FAKE_EXCLUDED, "commit": "e" * 40})
    at = _run("views/overview.py", "CVE-0000-0001")
    assert not at.exception, [e.value for e in at.exception]
    assert [c for c in at.code if c.language == "diff"] == []
    assert _diff_note(at) == [":material/info: diff 는 sources/CVE-0000-0001/patch.diff 가 있는 CVE 만 제공"]
    assert f"커밋 {'e' * 40}" in [c.value for c in at.caption]
    assert not any("http" in c.value for c in at.caption)


# ----------------------------------------------------------------- 취약 패턴 페이지


def _write_pattern(root: Path, cve: str, vuln_pattern: dict, changes: list[dict] | None = None) -> None:
    folder = root / "patterns"
    folder.mkdir(exist_ok=True)
    (folder / f"{cve}.json").write_text(
        json.dumps({"vuln_pattern": vuln_pattern, "analysis": {"changes": changes or []}}, ensure_ascii=False),
        encoding="utf-8",
    )


def _card_titles(at: AppTest) -> list[str]:
    names = {"**Source**", "**Guard**", "**Sink**", "**추가된 조건**", "**대상 API**", "**위험 API**", "**안전 API**"}
    return [m.value for m in at.markdown if m.value in names]


def _md_values(at: AppTest) -> list[str]:
    return [m.value for m in at.markdown]


def _codes(at: AppTest) -> list[str]:
    return [c.value for c in at.code if c.language == "java"]


GUARD_PATTERN = {
    "pattern_type": "GUARD_ADDITION",
    "source": {"status": "candidate", "candidates": [
        {"file": "A.java", "method": "a(String)", "params": [{"type": "String", "name": "pkg"}]},
        {"file": "B.java", "method": "b(int)", "params": [{"type": "int", "name": "uid"}]},
    ]},
    "guard": {"types": ["TEST_GUARD"], "apis": ["checkA", "checkB"], "locations": [
        {"file": "A.java", "method": "a(String)", "line": 10, "api": "checkA", "snippet": "checkA(pkg)",
         "type": "TEST_GUARD", "via_helper": "checkA → inner"},
        {"file": "B.java", "method": "b(int)", "line": 20, "api": "checkB", "snippet": "checkB(uid)", "type": "TEST_GUARD"},
    ]},
    "sink": [
        {"file": "A.java", "method": "a(String)", "line": 12, "call": "doA", "snippet": "x.doA(pkg)", "reason": "이유 A"},
        {"file": "B.java", "method": "b(int)", "line": 22, "call": "doB", "snippet": "y.doB(uid)"},
    ],
    "evidence": [
        {"file": "A.java", "method": "a(String)", "side": "after", "line": 10, "snippet": "checkA(pkg)", "what": "added_guard"},
    ],
}


def test_patterns_guard_addition_with_multiple_items(tmp_repo: Path) -> None:
    """Source·Guard·Sink 카드, 항목 여러 개는 목록으로 모두, Guard 유형은 한 번, api 는 위치 값만."""
    _write_pattern(tmp_repo, "CVE-2023-40105", GUARD_PATTERN,
                   [{"id": "chg-1", "file": "A.java", "class": "A", "signature": "a(String)", "status": "modified",
                     "pattern_type": "GUARD_ADDITION", "role": "changed", "formatting_only": False}])
    at = _run("views/patterns.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert _card_titles(at) == ["**Source**", "**Guard**", "**Sink**"]
    values = _md_values(at)
    # Source: status 그대로, file·method·params 만 (line·snippet 없음)
    assert any(c.value == "status: candidate" for c in at.caption)
    assert ":gray[params] String pkg" in values and ":gray[params] int uid" in values
    # Guard: '패치가 추가' 배지, 유형 한 번, api 는 각 위치 값, via_helper 는 있을 때만
    assert any("패치가 추가" in v for v in values)
    assert [c.value for c in at.caption].count("Guard 유형: TEST_GUARD") == 1
    assert [v for v in values if v.startswith(":gray[api]")] == [":gray[api] checkA", ":gray[api] checkB"]
    assert [v for v in values if v.startswith(":gray[via_helper]")] == [":gray[via_helper] checkA → inner"]
    # Sink: reason 은 있는 항목만
    assert [v for v in values if v.startswith(":gray[reason]")] == [":gray[reason] 이유 A"]
    # 항목 여러 개 → 1 / 2, 2 / 2
    assert [c.value for c in at.caption].count("1 / 2") == 3
    # 코드: guard 2 + sink 2 (패턴 탭) + evidence 1 (근거 코드 탭), 원문 그대로
    assert _codes(at) == ["checkA(pkg)", "checkB(uid)", "x.doA(pkg)", "y.doB(uid)", "checkA(pkg)"]
    # 변경 메서드 표
    assert len(at.dataframe) == 1
    assert list(at.dataframe[0].value.columns) == [
        "id", "file", "class", "signature", "status", "pattern_type", "role", "formatting_only"]


def test_patterns_api_replacement(tmp_repo: Path) -> None:
    _write_pattern(tmp_repo, "CVE-2023-40109", {
        "pattern_type": "API_REPLACEMENT",
        "unsafe_api": [{"file": "U.java", "method": "m()", "line": 5, "name": "read", "argc": 1, "snippet": "in.read(a)"}],
        "safe_api": [{"file": "U.java", "method": "m()", "line": 5, "name": "read", "argc": 2, "snippet": "in.read(a, b)"}],
        "evidence": [],
    })
    at = _run("views/patterns.py", "CVE-2023-40109")
    assert not at.exception, [e.value for e in at.exception]
    assert _card_titles(at) == ["**위험 API**", "**안전 API**"]
    values = _md_values(at)
    assert ":gray[argc] 1" in values and ":gray[argc] 2" in values
    assert _codes(at) == ["in.read(a)", "in.read(a, b)"]


def test_patterns_precondition_addition(tmp_repo: Path) -> None:
    _write_pattern(tmp_repo, "CVE-2023-40111", {
        "pattern_type": "PRECONDITION_ADDITION",
        "precondition": [{"file": "P.java", "method": "p(I)", "line": 3, "text": "x != null", "exit": "return"}],
        "target_api": [{"file": "P.java", "method": "p(I)", "line": 7, "call": "go", "snippet": "H.go(x)", "reason": "r"}],
        "evidence": [],
    })
    at = _run("views/patterns.py", "CVE-2023-40111")
    assert not at.exception, [e.value for e in at.exception]
    assert _card_titles(at) == ["**추가된 조건**", "**대상 API**"]
    values = _md_values(at)
    assert ":gray[exit] return" in values and ":gray[call] go" in values
    assert _codes(at) == ["x != null", "H.go(x)"]


def test_patterns_missing_file(tmp_repo: Path) -> None:
    at = _run("views/patterns.py", "CVE-2023-40105")  # tmp_repo 에는 patterns/ 가 없음
    assert not at.exception, [e.value for e in at.exception]
    notes = [c.value for c in at.caption if "취약 패턴 없음" in c.value]
    assert notes == [":material/info: 취약 패턴 없음 — 대표 결과 세트 밖"] * 3
    assert _card_titles(at) == [] and _codes(at) == [] and len(at.dataframe) == 0


# ----------------------------------------------------------------- 탐지 규칙 (tmp_path 가짜 결과)

SCM_TEXT = "; 가짜 규칙\n(method_invocation\n  name: (identifier) @call.name) @call\n"
HIT_COLUMNS = ["file", "method", "line", "api", "snippet", "reason", "target_id"]
N_HELP = "WARN 기준 N값은 아직 정하지 않음 (docs/design.md 차분 검증 N값)"


def _write_result(root: Path, cve: str, status: str, reason: str = "", max_other_hits: int | None = None,
                  other_hits: int = 0, after_target_hits: int = 0) -> None:
    folder = root / "examples/output" / cve
    (folder / "rules").mkdir(parents=True)
    (folder / "rules" / f"{cve}-t.scm").write_text(SCM_TEXT, encoding="utf-8")
    (folder / "rules" / f"{cve}-t.json").write_text(json.dumps({"rule_id": f"{cve}-t"}), encoding="utf-8")
    hit = {"file": "A.java", "cls": "A", "method": "a(int)", "line": 7, "api": "doA", "receiver": "x",
           "snippet": "x.doA(i)", "reason": "r", "target_id": "target-1"}
    raw = {
        "cve_id": cve, "rule_id": f"{cve}-t", "template_id": "t", "status": status, "reason": reason,
        "before": {"target_hits": 1, "other_hits": 0, "matched_target_ids": ["target-1"], "hits": [hit]},
        "after": {"target_hits": after_target_hits, "other_hits": other_hits,
                  "matched_target_ids": ["target-1"] if after_target_hits else [],
                  "hits": [dict(hit, line=9)] if after_target_hits else []},
        "expected_target_ids": ["target-1"], "max_other_hits": max_other_hits,
        "analysis_scope": "same_method_order", "path_sensitive": False, "caller_guard_checked": False,
    }
    (folder / "validation_result.json").write_text(json.dumps(raw), encoding="utf-8")


def _rules_md(at: AppTest) -> list[str]:
    return [m.value for m in at.markdown]


def test_rules_pass_without_limit(tmp_repo: Path) -> None:
    _write_result(tmp_repo, "CVE-2023-40105", "PASS", reason="ok")
    at = _run("views/rules.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    md = _rules_md(at)
    assert ":gray[rule_id] CVE-2023-40105-t · :gray[template_id] t · :gray[판정] " \
           ":green-badge[:material/check_circle: PASS]" in md
    assert not any(c.value.startswith("reason:") for c in at.caption)   # PASS 면 reason 없음
    # .scm 원문 (st.code 는 끝 줄바꿈 하나를 떼고 표시)
    assert [c.value for c in at.code] == [SCM_TEXT.rstrip("\n")]
    assert "**① 패치 전 대상 탐지** 1 / 1 · :gray[matched_target_ids] target-1" in md
    assert "**② 패치 후 대상 미탐지** :gray[target_hits] 0 · :gray[matched_target_ids] –" in md
    assert "**③ 패치 후 다른 위치** 0건" in md
    limit = [m for m in at.markdown if m.value == ":gray[허용 상한: 미정]"]
    assert len(limit) == 1 and limit[0].help == N_HELP
    caps = [c.value for c in at.caption]
    assert "분석 한계 · analysis_scope same_method_order · path_sensitive false · caller_guard_checked false" in caps
    assert "**패치 전 탐지 (before.hits)** :gray[· 줄 번호: 패치 전 코드 기준]" in md
    assert "**패치 후 탐지 (after.hits)** :gray[· 줄 번호: 패치 후 코드 기준]" in md
    assert len(at.dataframe) == 1 and list(at.dataframe[0].value.columns) == HIT_COLUMNS   # cls·receiver 없음
    assert "없음 (0건)" in caps
    assert len(at.json) == 2


def test_rules_warn_with_limit(tmp_repo: Path) -> None:
    _write_result(tmp_repo, "CVE-2023-40105", "WARN", reason="other hits 5 > 3", max_other_hits=3, other_hits=5)
    at = _run("views/rules.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    md = _rules_md(at)
    assert any(":orange-badge[:material/warning: WARN]" in v for v in md)
    assert "reason: other hits 5 > 3" in [c.value for c in at.caption]
    assert "**③ 패치 후 다른 위치** 5건" in md
    assert ":gray[허용 상한: 3건]" in md


def test_rules_fail_shows_reason_and_after_hits(tmp_repo: Path) -> None:
    _write_result(tmp_repo, "CVE-2023-40105", "FAIL", reason="after target hit", after_target_hits=1)
    at = _run("views/rules.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    md = _rules_md(at)
    assert any(":red-badge[:material/cancel: FAIL]" in v for v in md)
    assert "reason: after target hit" in [c.value for c in at.caption]
    assert "**② 패치 후 대상 미탐지** :gray[target_hits] 1 · :gray[matched_target_ids] target-1" in md
    assert len(at.dataframe) == 2
    assert [int(df.value["line"][0]) for df in at.dataframe] == [7, 9]


def test_rules_missing_result(tmp_repo: Path) -> None:
    at = _run("views/rules.py", "CVE-2023-40105")   # tmp_repo 에는 examples/output 이 없음
    assert not at.exception, [e.value for e in at.exception]
    notes = [c.value for c in at.caption if "탐지 규칙 없음" in c.value]
    assert notes == [":material/info: 탐지 규칙 없음 — 대표 결과 세트 밖"] * 3
    assert len(at.code) == 0 and len(at.dataframe) == 0 and len(at.json) == 0


def test_patterns_line_basis_per_card(tmp_repo: Path) -> None:
    """카드마다 줄 기준: 위험 API = 패치 전, 안전 API = 패치 후, evidence 는 side 값."""
    _write_pattern(tmp_repo, "CVE-2023-40109", {
        "pattern_type": "API_REPLACEMENT",
        "unsafe_api": [{"file": "U.java", "method": "m()", "line": 5, "name": "read", "argc": 1, "snippet": "in.read(a)"}],
        "safe_api": [{"file": "U.java", "method": "m()", "line": 5, "name": "read", "argc": 2, "snippet": "in.read(a, b)"}],
        "evidence": [{"file": "U.java", "method": "m()", "side": "after", "line": 5, "snippet": "in.read(a, b)",
                      "what": "replaced_call"}],
    })
    at = _run("views/patterns.py", "CVE-2023-40109")
    assert not at.exception, [e.value for e in at.exception]
    basis = [c.value for c in at.caption if c.value.startswith("줄 번호:")]
    assert basis == ["줄 번호: 패치 전 코드 기준", "줄 번호: 패치 후 코드 기준", "줄 번호: 패치 후 코드 기준"]


def test_patterns_source_card_has_no_line_basis(tmp_repo: Path) -> None:
    _write_pattern(tmp_repo, "CVE-2023-40105", GUARD_PATTERN)
    at = _run("views/patterns.py", "CVE-2023-40105")
    basis = [c.value for c in at.caption if c.value.startswith("줄 번호:")]
    # Guard 카드 + Sink 카드 + evidence 1 = 3, Source 카드에는 없음
    assert basis == ["줄 번호: 패치 후 코드 기준"] * 3


# ----------------------------------------------------------------- 변종 후보 · 절대 경로

CANDIDATE_HEADERS = ["서비스", "메서드", "Sink", "누락 Guard", "점수", "검토", "라벨", "fp 사유", "회고"]
HEADER_ONLY_TABLE = "| " + " | ".join(CANDIDATE_HEADERS) + " |\n|" + " --- |" * len(CANDIDATE_HEADERS)


def _make_representative(root: Path, cve: str) -> None:
    """대표 결과 판정에 필요한 파일 두 가지(patterns/<CVE>.json, examples/output/<CVE>/)만 tmp 에 만든다."""
    (root / "patterns").mkdir(exist_ok=True)
    (root / "patterns" / f"{cve}.json").write_text("{}", encoding="utf-8")
    (root / "examples/output" / cve).mkdir(parents=True, exist_ok=True)
SCAN_NOTE = ":material/hourglass_empty: 아직 스캔하지 않았습니다 (ranked_candidates.json / candidates.json 없음)"


def test_candidates_before_scan(tmp_repo: Path) -> None:
    """대표 결과 CVE, 후보 파일 없음 → '아직 스캔하지 않았습니다' + 열 머리만 (빈 표 'empty' 없음)."""
    _make_representative(tmp_repo, "CVE-2023-40105")
    at = _run("views/candidates.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert SCAN_NOTE in [c.value for c in at.caption]
    assert len(at.dataframe) == 0 and len(at.table) == 0   # 'empty' 글자를 그리는 표 요소를 쓰지 않음
    assert HEADER_ONLY_TABLE in [m.value for m in at.markdown]
    assert len(at.button) == 1   # 머리의 '다시 읽기' 뿐, 라벨 버튼 없음


def test_candidates_not_scan_target(tmp_repo: Path) -> None:
    """대표 결과가 아니면 '스캔 대상 아님 — <이유>'."""
    at = _run("views/candidates.py", "CVE-2023-40105")   # tmp_repo 에는 patterns·examples 없음
    assert not at.exception, [e.value for e in at.exception]
    caps = [c.value for c in at.caption]
    assert ":material/info: 스캔 대상 아님 — 대표 결과 세트 밖" in caps
    assert SCAN_NOTE not in caps
    assert HEADER_ONLY_TABLE in [m.value for m in at.markdown]


def test_candidates_table_from_fake_file(tmp_repo: Path) -> None:
    """design.md §2 필드만 쓴 가짜 후보 2개 (tmp_path)."""
    folder = tmp_repo / "examples/output/CVE-2023-40105"
    folder.mkdir(parents=True)
    cand = {
        "id": "c0ffee000001", "pattern_id": "p-1",
        "location": {"file": "services/X.java", "side": "aosp", "start_line": 10, "method": "doX(int)"},
        "matched": {"sink": {"file": "services/X.java", "side": "aosp", "start_line": 12}},
        "score": 0.7, "label": "unreviewed", "public": False, "missing_guard": "G",
        "reachability": "resolved", "review": {"verdict": "unsure"}, "retro": None, "status": "open",
    }
    (folder / "ranked_candidates.json").write_text(
        json.dumps({"candidates": [cand, dict(cand, id="c0ffee000002", public=True, score=0.4)]}), encoding="utf-8")
    at = _run("views/candidates.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert SCAN_NOTE not in [c.value for c in at.caption]
    # labels.json 이 없으면 두 후보 모두 '라벨 없음' → 비공개 (L5)
    assert "후보 2개 · 위치 비공개 (L5) 2개" in [c.value for c in at.caption]
    df = at.dataframe[0].value
    assert list(df.columns) == CANDIDATE_HEADERS and len(df) == 2
    assert len(df.columns) == 9 and "도달성" not in df.columns and "상태" not in df.columns
    assert list(df["메서드"]) == ["비공개 (L5)", "비공개 (L5)"] and list(df["점수"]) == [0.7, 0.4]
    assert "services/X.java" not in df.to_csv()
    assert "public" not in df.columns


def _web_scores(cve: str) -> list:
    from aosp1day.web import api
    return [r["score"] for r in api.candidates(cve)["rows"]]


@pytest.mark.parametrize("cve", sorted(p.parent.name for p in (ROOT / "examples/output").glob("CVE-*/candidates.json")))
def test_candidate_score_same_on_streamlit_and_web(cve: str) -> None:
    """Streamlit 후보 화면과 웹 API 후보 응답의 점수 칸이 같다 (둘 다 data.is_ranked). 지금 데이터는 모두 '–'."""
    st.cache_data.clear()
    at = _run("views/candidates.py", cve)
    assert not at.exception, [e.value for e in at.exception]
    shown = list(at.dataframe[0].value["점수"]) if at.dataframe else []   # 후보 0개면 표 없음 (CVE-2023-40105)
    assert shown == _web_scores(cve)
    assert set(shown) <= {data.SCORE_NONE}   # ranked_candidates.json 없음 (M7 순위 결과 미반영)


def test_candidate_score_same_on_streamlit_and_web_when_ranked(tmp_repo: Path) -> None:
    """ranked_candidates.json 이 있으면 두 화면 모두 파일 score 그대로."""
    folder = tmp_repo / "examples/output/CVE-2023-40105"
    folder.mkdir(parents=True)
    cand = {"id": "c0ffee000001", "location": {"file": "services/X.java", "method": "doX(int)"}, "score": 0.7}
    (folder / "ranked_candidates.json").write_text(
        json.dumps({"candidates": [cand, dict(cand, id="c0ffee000002", score=0.4)]}), encoding="utf-8")
    at = _run("views/candidates.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert list(at.dataframe[0].value["점수"]) == _web_scores("CVE-2023-40105") == [0.7, 0.4]


def test_rules_hide_absolute_paths(tmp_repo: Path) -> None:
    """validation_result·규칙 json 에 절대 경로가 있어도 화면에는 상대 경로만 (파일은 그대로)."""
    _write_result(tmp_repo, "CVE-2023-40105", "PASS")
    folder = tmp_repo / "examples/output/CVE-2023-40105"
    path = folder / "validation_result.json"
    raw = json.loads(path.read_text(encoding="utf-8"))
    raw["rule_file"] = str(tmp_repo / "output/CVE-2023-40105/rules/r.json")
    raw["query_file"] = "/home/someone/elsewhere/r.scm"
    raw["skipped_files"] = ["/home/someone/elsewhere/skip.java"]
    raw["before"]["hits"][0]["file"] = str(tmp_repo / "sources/CVE-2023-40105/before/A.java")
    path.write_text(json.dumps(raw), encoding="utf-8")
    rule = folder / "rules/CVE-2023-40105-t.json"
    rule.write_text(json.dumps({"rule_id": "x", "template_file": "/home/someone/t.scm"}), encoding="utf-8")

    at = _run("views/rules.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    shown = " ".join([json.dumps(json.loads(j.value), ensure_ascii=False) for j in at.json]
                     + [at.dataframe[0].value.to_csv()])
    assert "/home/" not in shown and str(tmp_repo) not in shown
    assert "output/CVE-2023-40105/rules/r.json" in shown and "<저장소 밖>/r.scm" in shown
    assert "<저장소 밖>/skip.java" in shown and "<저장소 밖>/t.scm" in shown
    assert "sources/CVE-2023-40105/before/A.java" in shown
    assert json.loads(path.read_text(encoding="utf-8"))["query_file"] == "/home/someone/elsewhere/r.scm"   # 원본 그대로


# ----------------------------------------------------------------- 처리 상태 한 줄 (개요)


def _status_line(at: AppTest) -> list[str]:
    return [c.value for c in at.caption if "처리 상태:" in c.value]


def _status_help(at: AppTest) -> list[str | None]:
    return [c.help or None for c in at.caption if "처리 상태:" in c.value]


def _raw_hold_short(cve: str) -> tuple[str, str]:
    """inventory 원본에서 만든 (코드만 쓴 상단 줄, ⓘ 설명)."""
    inv = _raw("cve_inventory.json")
    codes = next(c for c in inv["cases"] if c["patch"]["cve"] == cve)["hold_reasons"]
    return ("보류 — " + " · ".join(codes),
            "\n".join(f"- **{c}**: {inv['hold_reason_codes'][c]}" for c in codes))


def test_overview_status_line_real_cases() -> None:
    """상단 줄은 코드만, 설명은 ⓘ. 설명이 따로 없는 상태(대표 결과·범위 밖)는 문구 그대로, ⓘ 없음."""
    at = _run("views/overview.py", "CVE-2023-40105")
    assert _status_line(at) == [":material/check_circle: 처리 상태: 대표 결과"] and _status_help(at) == [None]
    at = _run("views/overview.py", "CVE-2021-0327")
    assert _status_line(at) == [":material/info: 처리 상태: 범위(2023~2025) 밖 참고용"] and _status_help(at) == [None]
    for cve in ("CVE-2023-21244", "CVE-2024-31318"):
        line, help_text = _raw_hold_short(cve)
        at = _run("views/overview.py", cve)
        assert _status_line(at) == [f":material/info: 처리 상태: {line}"]
        assert _status_help(at) == [help_text]
    # EXCLUDED 만 있으면 제외 상자가 이미 이유를 보여 주므로 한 줄을 더 쓰지 않음
    assert _status_line(_run("views/overview.py", "CVE-2023-40091")) == []
    # 상태 둘: 보류 이유만 한 줄, 제외 이유는 제외 상자에
    at = _run("views/overview.py", "CVE-2025-48549")
    line, help_text = _raw_hold_short("CVE-2025-48549")
    assert _status_line(at) == [f":material/info: 처리 상태: {line}"] and _status_help(at) == [help_text]
    assert sum("제외 사유" in m.value for m in at.markdown) == 1


def test_missing_notes_use_processing_text() -> None:
    """취약 패턴·탐지 규칙·변종 후보의 '결과 없음' 안내가 같은 이유 문구를 쓴다 (실제 데이터)."""
    from aosp1day.dashboard import data as d
    entry = {e.cve_id: e for e in d.load_cve_list()}["CVE-2021-0327"]
    reason = d.processing_status(entry).text
    caps = lambda page: [c.value for c in _run(page, "CVE-2021-0327").caption]
    assert f":material/info: 취약 패턴 없음 — {reason}" in caps("views/patterns.py")
    assert f":material/info: 탐지 규칙 없음 — {reason}" in caps("views/rules.py")
    assert f":material/info: 스캔 대상 아님 — {reason}" in caps("views/candidates.py")
    # 보류 CVE 도 다른 페이지에서는 긴 설명 그대로 (개요 상단 줄만 코드로 줄임)
    long_text = _raw_hold_text("CVE-2023-21244")
    assert long_text in d.processing_status({e.cve_id: e for e in d.load_cve_list()}["CVE-2023-21244"]).text
    for page, what in (("views/patterns.py", "취약 패턴"), ("views/rules.py", "탐지 규칙")):
        assert f":material/info: {what} 없음 — {long_text}" in [c.value for c in _run(page, "CVE-2023-21244").caption]
    assert f":material/info: 스캔 대상 아님 — {long_text}" in caps_for("CVE-2023-21244")
    # #60 이후 40105 는 candidates.json 이 있고 후보 0개 → "스캔 전" 이 아니라 "후보 N개" (N 은 파일에서 직접 셈)
    raw = json.loads((ROOT / "examples/output/CVE-2023-40105/candidates.json").read_text(encoding="utf-8"))
    caps_40105 = caps_for("CVE-2023-40105")
    assert f"후보 {len(raw['candidates'])}개" in caps_40105 and SCAN_NOTE not in caps_40105


def caps_for(cve: str) -> list[str]:
    return [c.value for c in _run("views/candidates.py", cve).caption]


# ----------------------------------------------------------------- 보고서 페이지 (tmp_path 가짜 report·eval)

GLOBAL_NOTE = ":material/public: 전체 CVE 기준 (상단 CVE 선택과 무관)"


def _report(cve: str = "CVE-2023-40105") -> AppTest:
    at = _run("views/report.py", cve)
    assert not at.exception, [e.value for e in at.exception]
    return at


def _texts(at: AppTest) -> list[str]:
    return [m.value for m in at.markdown] + [c.value for c in at.caption]


def test_report_page_before_eval_and_report(tmp_repo: Path) -> None:
    at = _report()
    assert [t.label for t in at.tabs] == ["평가 결과", "보고서 미리보기", "다운로드"]
    texts = _texts(at)
    assert GLOBAL_NOTE in texts
    assert ":gray[:material/hourglass_empty: **평가 전 (M11)**]" in texts
    assert texts.count(":gray[:material/hourglass_empty: **보고서 생성 전 (M9)**]") == 2   # 미리보기·다운로드
    assert len(at.get("download_button")) == 0
    # 범위 밖 표 (실제 dataset 복사본): 기대값은 복사본 원본 파일에서 직접 센 값
    from collections import Counter
    order = lambda c: sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))
    excl = order(Counter(c["exclude_reason"] for c in _raw("excluded_cases.json", tmp_repo)["cases"]))
    inv = _raw("cve_inventory.json", tmp_repo)
    hold = order(Counter(code for c in inv["cases"] for code in c.get("hold_reasons", []) or []))
    df = at.dataframe[0].value
    assert list(zip(df["사유"], df["기록 수"])) == excl
    assert "부분 제외" in df["메모"][0] and df["메모"][1] == ""
    # 보류 사유 표: #57 병합 후 채워짐 (코드·설명·기록 수 모두 inventory 원본 값)
    hold_df = at.dataframe[1].value
    assert list(zip(hold_df["사유"], hold_df["기록 수"])) == hold
    assert list(hold_df["설명"]) == [inv["hold_reason_codes"][c] for c, _ in hold]
    assert f":material/info: {data.HOLD_PENDING_TEXT}" not in texts
    assert not any("합계" in t for t in texts)


def test_report_page_with_eval_and_report(tmp_repo: Path) -> None:
    out = tmp_repo / "examples/output"
    (out / "CVE-2023-40105").mkdir(parents=True)
    (out / "eval.json").write_text(json.dumps({
        "per_cve": [{"cve_id": "CVE-2023-40105", "method_match": 1.0}],
        "detection_rate": 0.5, "analysis_accuracy": None,
        "retro_fake_key": 999,          # Evaluation 에 없는 키 → 화면에 나오면 안 됨
    }), encoding="utf-8")
    (out / "CVE-2023-40105/report.md").write_text("# 가짜 보고서\n\n본문 줄", encoding="utf-8")
    (out / "CVE-2023-40105/report.json").write_text("{}", encoding="utf-8")
    (out / "CVE-2023-40105/report.html").write_text("<p>x</p>", encoding="utf-8")
    at = _report()
    texts = _texts(at)
    assert "평가 전 (M11)" not in " ".join(texts)
    assert [c.value for c in at.caption if c.value in data.EVAL_METRICS] == list(data.EVAL_METRICS)
    assert "0.5" in texts and "per_cve 1건" in texts
    assert not any("retro_fake_key" in t or "999" in t for t in texts)
    assert list(at.dataframe[0].value.columns) == list(data.EVAL_PER_CVE)
    assert "# 가짜 보고서\n\n본문 줄" in texts                                   # 미리보기
    assert [b.label for b in at.get("download_button")] == ["report.md", "report.json", "report.html"]


def test_report_eval_tab_independent_of_cve(tmp_repo: Path) -> None:
    """평가 결과 탭은 상단 CVE 와 무관: 두 CVE 에서 같은 내용."""
    a, b = _report("CVE-2023-40105"), _report("CVE-2023-40091")
    pick = lambda at: ([m.value for m in at.tabs[0].markdown], [c.value for c in at.tabs[0].caption],
                       [d.value.to_dict() for d in at.tabs[0].dataframe])
    assert pick(a) == pick(b)


# ----------------------------------------------------------------- 최신 Android 패치 반영 · 스캔 기준 (tmp_path 가짜 latest_check)


def _fake_latest(root: Path, cve: str, verdict: str, checked_in: str = "same_method") -> None:
    value = {"cve_id": cve, "aosp_revision": "abcdef0123456789", "verdict": verdict,
             "checks": [] if verdict == "미반영 의심" else [{
                 "file": "svc/FakeSvc.java", "method": "FakeSvc.target(int)", "method_found": True, "source": "worktree",
                 "added_code": {"kind": "guard", "expected": "enforceFake", "found": "enforceFake(a)", "line": 77,
                                "checked_in": checked_in,
                                "delegate": "FakeSvc.inner(int)" if checked_in == "delegate_1hop" else None}}],
             "rule_hits_at_original": 0, "notes": []}
    (root / "examples/output" / cve).mkdir(parents=True, exist_ok=True)
    (root / "examples/output" / cve / "latest_check.json").write_text(json.dumps(value, ensure_ascii=False),
                                                                     encoding="utf-8")


def _latest_caption(at: AppTest) -> list:
    return [c for c in at.caption if ":material/verified:" in c.value]


def _target_name() -> str:
    t = data.load_scan_target()
    return t.name


@pytest.mark.parametrize("checked_in, tail", [
    ("same_method", "반영됨 · 근거 FakeSvc.java:77"),
    ("delegate_1hop", "반영됨 · 근거 FakeSvc.java:77 · 위임된 메서드에서 확인"),
])
def test_overview_latest_patched(tmp_repo: Path, checked_in: str, tail: str) -> None:
    _fake_latest(tmp_repo, "CVE-2023-40105", "반영됨", checked_in)
    at = _run("views/overview.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    (cap,) = _latest_caption(at)
    assert cap.value == f":material/verified: {_target_name()} (abcdef01): {tail}"
    assert "svc/FakeSvc.java" in cap.help and "source worktree" in cap.help


def test_overview_latest_suspect_hides_location(tmp_repo: Path) -> None:
    _fake_latest(tmp_repo, "CVE-2023-40105", "미반영 의심")
    at = _run("views/overview.py", "CVE-2023-40105")
    (cap,) = _latest_caption(at)
    assert cap.value == f":material/verified: {_target_name()} (abcdef01): 미반영 의심 (L5, 팀 확인 중)"
    assert cap.help == data.LATEST_METHOD_HELP and "FakeSvc" not in cap.help


def test_overview_latest_no_file(tmp_repo: Path) -> None:
    t = data.load_scan_target()
    at = _run("views/overview.py", "CVE-2023-40105")
    (cap,) = _latest_caption(at)
    assert cap.value == f":material/verified: {t.name} ({t.commit[:8]}): 확인 안 함 (대표 결과 5건만)"
    assert not cap.help


def test_overview_latest_real_40111() -> None:
    """실제 latest_check.json: 기대값은 그 파일에서 직접 만든다."""
    raw = json.loads((ROOT / "examples/output/CVE-2023-40111/latest_check.json").read_text(encoding="utf-8"))
    found = [c for c in raw["checks"] if c["added_code"] and c["added_code"]["found"]]
    at = _run("views/overview.py", "CVE-2023-40111")
    (cap,) = _latest_caption(at)
    expected = f"{_target_name()} ({raw['aosp_revision'][:8]}): {raw['verdict']} · 근거 " + ", ".join(
        f"{Path(c['file']).name}:{c['added_code']['line']}" for c in found)
    if any(c["added_code"]["checked_in"] == "delegate_1hop" for c in found):
        expected += " · 위임된 메서드에서 확인"
    assert cap.value == f":material/verified: {expected}"


def test_diff_title_real() -> None:
    src = json.loads((ROOT / "sources/CVE-2023-40105/source.json").read_text(encoding="utf-8"))
    entry = {e.cve_id: e for e in data.load_cve_list()}["CVE-2023-40105"]
    at = _run("views/overview.py", "CVE-2023-40105")
    want = f"**원래 패치 ({src['committed_at'][:7]}, 영향 버전 {', '.join(entry.affected_versions) or '–'})**"
    assert want in [m.value for m in at.markdown]


def test_scan_basis_line_on_candidates_and_report() -> None:
    """실제 candidates.json·aosp_target.md 값으로 만든 문구가 두 페이지 위에 있고, 값이 맞아서 경고가 없다."""
    whole = json.loads((ROOT / "examples/output/candidates.json").read_text(encoding="utf-8"))
    t = data.load_scan_target()
    want = f":material/deployed_code: 스캔 기준: {t.name} ({t.branch}@{whole['aosp_revision'][:8]})"
    for page in ("views/candidates.py", "views/report.py"):
        caps = [c.value for c in _run(page, "CVE-2023-40105").caption]
        assert want in caps, (page, caps)
        assert not any(":material/warning:" in c for c in caps)


def test_report_latest_table(tmp_repo: Path) -> None:
    _fake_latest(tmp_repo, "CVE-2023-40105", "반영됨")
    _fake_latest(tmp_repo, "CVE-2023-40111", "반영됨", "delegate_1hop")
    _fake_latest(tmp_repo, "CVE-2023-40094", "미반영 의심")
    at = _run("views/report.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert f"**{_target_name()} 패치 반영 (3건)**" in [m.value for m in at.markdown]
    df = next(d.value for d in at.dataframe if "판정" in d.value.columns)
    assert list(df["CVE"]) == ["CVE-2023-40094", "CVE-2023-40105", "CVE-2023-40111"]
    assert list(df["판정"]) == ["미반영 의심", "반영됨", "반영됨"]
    assert list(df["확인 위치"]) == ["–", "같은 메서드", "위임된 메서드 (1단계)"]
    assert list(df["원래 위치 재탐지"]) == [0, 0, 0]


def test_diff_tab_without_patch_has_no_title() -> None:
    """patch.diff 가 없는 CVE(CVE-2023-21244): '원래 패치' 제목 없이 안내만."""
    assert not (ROOT / "sources/CVE-2023-21244/patch.diff").exists()
    at = _run("views/overview.py", "CVE-2023-21244")
    assert not any(m.value.startswith("**원래 패치") for m in at.markdown)
    assert ":material/info: diff 는 sources/CVE-2023-21244/patch.diff 가 있는 CVE 만 제공" in [c.value for c in at.caption]


def test_reason_tables_put_count_second(tmp_repo: Path) -> None:
    """제외·보류 사유 표: 기록 수가 사유 바로 뒤 (설명이 길어도 가로 스크롤 없이 보이게)."""
    at = _run("views/report.py", "CVE-2023-40105")
    tables = [d.value for d in at.dataframe if "사유" in d.value.columns]
    assert [list(t.columns) for t in tables] == [["사유", "기록 수", "설명", "메모"], ["사유", "기록 수", "설명"]]


def test_candidates_page_labels_and_l5(tmp_repo: Path) -> None:
    """가짜 후보 4개(fp·tp·hold·라벨 없음) + 가짜 labels.json: 비공개 후보 위치가 표에 안 나옴, ⓘ 에 공개 기준·라벨러."""
    out = tmp_repo / "examples/output"
    (out / "CVE-2023-40105").mkdir(parents=True)
    ref = lambda name: {"file": f"svc/{name}.java", "start_line": 5, "method": f"{name}(int)"}
    cands = [{"id": f"X:{n}", "cve_id": "CVE-2023-40105", "location": ref(n), "matched": {"sink": ref(n)},
              "missing_guard": "PERMISSION", "score": 0.0, "label": "unreviewed"} for n in ("fp1", "tp1", "hold1", "none1")]
    (out / "CVE-2023-40105/candidates.json").write_text(json.dumps({"candidates": cands}), encoding="utf-8")
    (out / "labels.json").write_text(json.dumps({
        "labelers": {"A": "가짜 1차", "B": "미정"}, "fp_reasons": {"FAKE_FP": "가짜 설명"}, "disclosure": "가짜 공개 기준",
        "labels": {"X:fp1": {"label": "fp", "fp_reason": "FAKE_FP", "note": "n"},
                   "X:tp1": {"label": "tp", "note": "비밀"}, "X:hold1": {"label": "hold", "note": "비밀"}}},
        ensure_ascii=False), encoding="utf-8")
    at = _run("views/candidates.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    cap = next(c for c in at.caption if c.value.startswith("후보 "))
    assert cap.value == "후보 4개 · 위치 비공개 (L5) 3개"
    assert cap.help.startswith("- 공개 기준: 가짜 공개 기준\n- 라벨러 A: 가짜 1차 · B: 미정\n")   # + 점수 줄 (순위 결과 없음)
    assert data.RANKING_NOTE in cap.help.splitlines()[-1]
    df = at.dataframe[0].value
    assert list(df["라벨"]) == ["fp", "tp", "hold", "unreviewed"]
    assert list(df["fp 사유"]) == ["FAKE_FP", "", "", ""]
    assert list(df["메서드"]) == ["fp1(int)", "비공개 (L5)", "비공개 (L5)", "비공개 (L5)"]
    shown = df.to_csv()
    assert "tp1" not in shown and "hold1" not in shown and "none1" not in shown and "비밀" not in shown
    assert len(at.button) == 1   # '다시 읽기' 뿐, 라벨 저장 버튼 없음


def _guard_items(at: AppTest) -> list[str]:
    return [m.value for m in at.markdown if m.value.startswith(":gray[mode · effect]")]


def test_guard_mode_effect_real() -> None:
    """실제 patterns: Guard 위치마다 mode · effect 한 줄 (값은 patterns 파일에서)."""
    for cve in ("CVE-2023-40105", "CVE-2024-0037"):
        locs = json.loads((ROOT / f"patterns/{cve}.json").read_text(encoding="utf-8"))["vuln_pattern"]["guard"]["locations"]
        want = [":gray[mode · effect] " + " · ".join(l[k] for k in ("mode", "effect") if l.get(k)) for l in locs
                if l.get("mode") or l.get("effect")]
        assert _guard_items(_run("views/patterns.py", cve)) == want


def test_guard_mode_effect_missing(tmp_repo: Path) -> None:
    """mode·effect 가 없는 Guard 위치(가짜 패턴)는 줄을 생략, 한쪽만 있으면 그것만."""
    (tmp_repo / "patterns").mkdir()
    pattern = json.loads((ROOT / "patterns/CVE-2023-40105.json").read_text(encoding="utf-8"))
    loc = pattern["vuln_pattern"]["guard"]["locations"][0]
    loc.pop("mode", None)
    loc.pop("effect", None)
    second = dict(loc, effect="throws")
    pattern["vuln_pattern"]["guard"]["locations"] = [loc, second]
    (tmp_repo / "patterns/CVE-2023-40105.json").write_text(json.dumps(pattern), encoding="utf-8")
    at = _run("views/patterns.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert _guard_items(at) == [":gray[mode · effect] throws"]


# ----------------------------------------------------------------- 개요 숫자 카드 4개 (선택한 CVE)


def _metrics(at: AppTest) -> dict[str, tuple[str, str]]:
    return {m.label: (m.value, m.proto.delta) for m in at.metric}


def test_kpi_cards_empty_values(tmp_repo: Path) -> None:
    """규칙·후보 파일이 없으면 0 이 아니라 '규칙 없음' · '스캔 전'(대표 결과) · '–'."""
    at = _run("views/overview.py", "CVE-2023-21244")      # 대표 결과 아님
    assert not at.exception, [e.value for e in at.exception]
    entry = {e.cve_id: e for e in data.load_cve_list()}["CVE-2023-21244"]
    assert _metrics(at) == {"수정 유형": (entry.pattern_type, ""), "규칙 판정": ("규칙 없음", ""),
                            "변종 후보 수": ("–", ""), "판정 진행률": ("–", "")}
    _make_representative(tmp_repo, "CVE-2023-40105")
    at = _run("views/overview.py", "CVE-2023-40105")
    assert _metrics(at)["변종 후보 수"] == ("스캔 전", "") and _metrics(at)["판정 진행률"] == ("–", "")
    assert not any(v in ("0", "0개") for v, _ in _metrics(at).values())


def test_kpi_cards_with_fake_files(tmp_repo: Path) -> None:
    _write_result(tmp_repo, "CVE-2023-40105", "WARN")
    out = tmp_repo / "examples/output"
    ref = {"file": "svc/F.java", "start_line": 1, "method": "f()"}
    cands = [{"id": f"X:{n}", "cve_id": "CVE-2023-40105", "location": ref, "matched": {"sink": ref}, "label": "unreviewed"}
             for n in ("a", "b", "c", "d")]
    (out / "CVE-2023-40105/candidates.json").write_text(json.dumps({"candidates": cands}), encoding="utf-8")
    (out / "labels.json").write_text(json.dumps({"labels": {"X:a": {"label": "fp"}, "X:b": {"label": "fp"},
                                                            "X:c": {"label": "hold"}}}), encoding="utf-8")
    m = _metrics(_run("views/overview.py", "CVE-2023-40105"))
    assert m["규칙 판정"][0] == "WARN"
    assert m["변종 후보 수"] == ("4개", "위치 비공개 (L5) 2개")      # hold 1 + 라벨 없음 1
    assert m["판정 진행률"] == ("3 / 4", "tp 0 · fp 2 · hold 1")


def test_kpi_cards_real() -> None:
    """실제 파일: 40094·40105. 기대값은 validation_result.json·candidates.json·labels.json 에서."""
    labels = json.loads((ROOT / "examples/output/labels.json").read_text(encoding="utf-8"))["labels"]
    bm = data.baseline_match()
    for cve in ("CVE-2023-40094", "CVE-2023-40105"):
        status = json.loads((ROOT / f"examples/output/{cve}/validation_result.json").read_text(encoding="utf-8"))["status"]
        cands = json.loads((ROOT / f"examples/output/{cve}/candidates.json").read_text(encoding="utf-8"))["candidates"]
        labs = [labels[c["id"]]["label"] for c in cands]
        m = _metrics(_run("views/overview.py", cve))
        assert m["규칙 판정"] == (status, bm.label)
        # #83 에서 fp 로 바뀐 후보도 이미 마스킹된 것은 계속 비공개 (data.is_private)
        private = sum(lab != "fp" or ":masked-" in c["id"] for lab, c in zip(labs, cands))
        assert m["변종 후보 수"] == (f"{len(cands)}개", f"위치 비공개 (L5) {private}개" if private else "")
        if cands:
            assert m["판정 진행률"] == (f"{len(labs)} / {len(cands)}",
                                     " · ".join(f"{k} {labs.count(k)}" for k in ("tp", "fp", "hold")))
        else:
            assert m["판정 진행률"] == ("–", "")


# ----------------------------------------------------------------- 보고서 평가 결과 (evaluation.json)


def test_report_evaluation_real() -> None:
    """실제 evaluation.json: 주 지표 줄과 네 표 (기대값은 파일에서, 비율은 % 표기만)."""
    ev = json.loads((ROOT / "examples/output/evaluation/evaluation.json").read_text(encoding="utf-8"))
    at = _run("views/report.py", "CVE-2023-40105")
    assert not at.exception, [e.value for e in at.exception]
    assert "**평가 (evaluation.json)**" in [m.value for m in at.markdown]
    assert ":gray[:material/hourglass_empty: **평가 전 (M11)**]" not in [m.value for m in at.markdown]
    ab = ev["accuracy"]["track_A_B"]
    line = next(c.value for c in at.caption if c.value.startswith("주 지표 Track A+B"))
    assert f"Precision {data.pct(ab['precision'])} · 오탐률 {data.pct(ab['fp_rate'])}" in line
    assert f"후보 {ab['candidates']} (tp {ab['tp']} · fp {ab['fp']} · hold {ab['hold']})" in line
    assert line.endswith("κ" + _expected_kappa_text(ROOT))
    inner = [t.label for t in at.tabs if t.label not in ("평가 결과", "보고서 미리보기", "다운로드")]
    assert inner == [f"{data.load_scan_target().name} 반영", "규칙 유효성", "유사 결함 탐지", "후보 정확성", "fp 사유",
                     "회고 검증", "도달성", "grep 비교", "라벨 일치도"]
    # Android 17 표는 첫 안쪽 탭 안에만 (평가 아래 예전 자리에는 굵은 제목이 없음)
    assert not any(m.value.endswith("건)**") and "패치 반영 (" in m.value for m in at.markdown)
    assert any(re.search(r"패치 반영 \(\d+건\)$", c.value) for c in at.caption)
    frames = [d.value for d in at.dataframe]
    scan = next(f for f in frames if "파싱" in f.columns)
    assert list(scan["CVE"]) == [s["cve"] for s in ev["scan"]]
    assert list(scan["후보"]) == [s["candidates"] for s in ev["scan"]]
    acc = next(f for f in frames if "Precision" in f.columns)
    assert list(acc["tp"])[:2] == [ev["accuracy"]["all"]["tp"], ab["tp"]]
    fp = next(f for f in frames if "설명" in f.columns and "전체" in f.columns)
    assert dict(zip(fp["사유"], fp["전체"])) == ev["fp_reasons"]["all"]


# ----------------------------------------------------------------- 후보 상세 · 공개 기준 표시 (Step 6·8)


def _select_row(at: AppTest, cve: str, row: int) -> AppTest:
    at.session_state[f"candidate_table_{cve}"] = {"selection": {"rows": [row], "columns": [], "cells": []}}
    at.run()
    return at


def _fake_candidates_with_labels(root: Path) -> None:
    out = root / "examples/output"
    (out / "CVE-2023-40105").mkdir(parents=True, exist_ok=True)
    ref = lambda n: {"file": f"services/core/java/com/android/server/fake/{n}.java", "start_line": 9,
                     "method": f"{n}(int)", "snippet": f"{n}Call()", "side": "aosp", "revision": "abcdef0123456789"}
    cands = [{"id": f"X:{n}", "cve_id": "CVE-2023-40105", "location": ref(n), "matched": {"sink": ref(n)},
              "missing_guard": "PERMISSION", "reason": "fake_reason", "score": 0.0, "label": "unreviewed"}
             for n in ("PubOne", "SecretTwo")]
    (out / "CVE-2023-40105/candidates.json").write_text(json.dumps({"candidates": cands}), encoding="utf-8")
    (out / "labels.json").write_text(json.dumps({
        "labels": {"X:PubOne": {"label": "fp", "fp_reason": "F", "note": "공개 근거 note", "verified": "확인됨"},
                   "X:SecretTwo": {"label": "tp", "note": "비밀 근거"}}}, ensure_ascii=False), encoding="utf-8")


def test_candidate_detail_public_row(tmp_repo: Path) -> None:
    _fake_candidates_with_labels(tmp_repo)
    at = _run("views/candidates.py", "CVE-2023-40105")
    assert ":material/touch_app: 표에서 후보 행을 고르면 상세가 여기에 표시됩니다" in [c.value for c in at.caption]
    at = _select_row(at, "CVE-2023-40105", 0)
    assert not at.exception, [e.value for e in at.exception]
    md = [m.value for m in at.markdown]
    assert ":gray[위치] services/core/java/com/android/server/fake/PubOne.java:9" in md
    assert ":gray[missing\\_guard] PERMISSION" not in md   # 이름은 이스케이프하지 않음
    assert ":gray[missing_guard] PERMISSION" in md
    assert ":gray[reason] fake\\_reason" in md
    assert ":gray[라벨 note] 공개 근거 note" in md and ":gray[verified] 확인됨" in md
    assert f":gray[도달성] {data.REACH_DETAIL_NONE}" in md   # 우리 문구는 이스케이프하지 않음
    assert data.REACH_DETAIL_NONE == "후보별 결과는 저장소에 없음 (L5) · 집계는 보고서 > 도달성"
    assert [c.value for c in at.code] == ["PubOneCall()"]
    assert list(at.dataframe[0].value["서비스"]) == ["fake", "비공개 (L5)"]


def test_candidate_detail_private_row_shows_one_line(tmp_repo: Path) -> None:
    _fake_candidates_with_labels(tmp_repo)
    at = _select_row(_run("views/candidates.py", "CVE-2023-40105"), "CVE-2023-40105", 1)
    assert not at.exception, [e.value for e in at.exception]
    assert f":material/lock: {data.PRIVATE_DETAIL_TEXT}" in [c.value for c in at.caption]
    assert not any(m.value.startswith(":gray[") for m in at.markdown) and len(at.code) == 0
    shown = _screen_text(at)
    assert "SecretTwo" not in shown and "비밀 근거" not in shown


def test_mask_notice_on_candidates_and_report() -> None:
    for page in ("views/candidates.py", "views/report.py"):
        cap = next(c for c in _run(page, "CVE-2023-40094").caption if data.MASK_NOTICE in c.value)
        assert cap.value == f":material/lock: {data.MASK_NOTICE}" and cap.help == data.MASK_HELP
    assert len(_run("views/candidates.py", "CVE-2023-40094").button) == 1   # 공개/비공개 전환 버튼 없음


def _screen_text(at: AppTest) -> str:
    """AppTest 화면의 글자를 모두 모음 (값·도움말·표·숫자 카드·탭·선택지)."""
    out: list[str] = []
    for kind in ("markdown", "caption", "code", "text", "json", "title", "header", "subheader",
                 "error", "warning", "info", "success", "exception"):
        for e in getattr(at, kind, []):
            out.append(str(e.value))
            out.append(str(getattr(e, "help", "") or ""))
    for d in at.dataframe:
        out.append(d.value.to_csv())
    for m in at.metric:
        out += [m.label, str(m.value), m.proto.delta, m.proto.help]
    out += [t.label for t in at.tabs]
    for kind in ("radio", "selectbox", "multiselect", "button_group"):
        for w in at.get(kind):
            out.append(json.dumps(getattr(w, "options", []) or [], ensure_ascii=False, default=str))
    return "\n".join(out)


L5_MASK_TEXT = "(비공개: L5)"   # PR #79 mask_l5.py 가 파일에 쓰는 값


def _is_masked(c: dict) -> bool:
    loc = c.get("location") or {}
    return bool(c.get("masked")) or ":masked-" in str(c.get("id", "")) or loc.get("file") == L5_MASK_TEXT


def _private_values(root: Path = ROOT) -> tuple[set[str], list[tuple[str, int]]]:
    """labels.json·candidates.json 에서 직접 꺼낸 비공개 후보 값 (기대값 하드코딩 없음).

    file 은 공개 후보와 같은 파일이면 'file:줄' 로만 본다 (같은 파일의 공개 fp 후보는 보여야 하므로).
    method·file 이름 하나만으로 된 값이 원래 패치 쪽 공개 파일(patterns/, validation_result, rules/, inventory)에
    글자 그대로 있으면 뺀다 (패치 메서드와 이름이 같은 경우 — 그 이름은 패치 정보로 이미 공개).
    'file:줄' · snippet · note · 원본 후보 id 는 항상 본다 (마스킹된 값 "(비공개: L5)"·":masked-N" 은 빼고).
    돌려주는 값: (화면에 나오면 안 되는 문자열, 비공개 후보의 (CVE, 표 행 번호)).
    """
    public_patch = "\n".join(p.read_text(encoding="utf-8", errors="replace") for p in [
        *sorted((root / "patterns").glob("*.json")),
        *sorted((root / "examples/output").glob("CVE-*/validation_result.json")),
        *sorted((root / "examples/output").glob("CVE-*/rules/*")),
        root / "dataset/cve_inventory.json",
    ])
    labels = json.loads((root / "examples/output/labels.json").read_text(encoding="utf-8"))["labels"]
    secret: set[str] = set()
    rows: list[tuple[str, int]] = []
    public_files: set[str] = set()
    privates: list[dict] = []
    for folder in sorted((root / "examples/output").glob("CVE-*")):
        path = folder / "candidates.json"
        if not path.is_file():
            continue
        for i, c in enumerate(json.loads(path.read_text(encoding="utf-8"))["candidates"]):
            if labels.get(c["id"], {}).get("label") == "fp" and not _is_masked(c):
                public_files.add(c["location"]["file"])
            else:
                privates.append(c)
                rows.append((folder.name, i))
    for c in privates:
        # 원본 후보 id (#84 나연 리뷰: 공개용 보고서에 남아 있었음). 이미 마스킹된 id(:masked-N)는 공개해도 되는 값이라 뺌
        if c.get("id") and ":masked-" not in c["id"]:
            secret.add(c["id"])
        for ref in (c["location"], (c.get("matched") or {}).get("sink") or {}):
            file, line = ref.get("file"), ref.get("start_line")
            if file and file != "(비공개: L5)":
                secret.add(f"{file}:{line}")
                if file not in public_files and file not in public_patch:
                    secret.add(file)
            method, snippet = ref.get("method"), ref.get("snippet")
            if method and method != "(비공개: L5)" and method not in public_patch:
                secret.add(method)
            if snippet and snippet != "(비공개: L5)":
                secret.add(snippet)
        note = labels.get(c["id"], {}).get("note")
        if note and note != "(비공개: L5)":
            secret.add(note)
    return secret, rows


def check_no_private_leak(root: Path = ROOT) -> dict[str, int]:
    """root 의 examples/output(원본 또는 #79 마스킹 형식)으로 화면을 돌려 비공개 후보 값이 나오지 않는지 확인.

    - 비공개 행(private_rows)은 반드시 있어야 함. 각 행을 고르면 표의 서비스·메서드·Sink 가 '비공개 (L5)',
      상세는 '위치·코드·근거 비공개 (L5)' 한 줄.
    - 비공개 원본 값(secret)은 파일에 남아 있을 때만 비교 (#79 처럼 이미 마스킹돼 있으면 비교할 원본 값이 없음).
    - 보고서 미리보기(M9 공개용 report*.md) 본문이 검사한 화면 글자에 있어야 하고, 내려받는 파일 내용도 함께 검사.
    data.REPO_ROOT 는 부르는 쪽이 root 로 맞춘다. 돌려주는 값은 개수만 (L5).
    """
    secret, private_rows = _private_values(root)
    assert private_rows                     # 실제 데이터에 비공개 후보가 있어야 의미 있는 검사
    texts: list[str] = []
    for entry in data.load_cve_list():
        for page in PAGES:
            at = _run(page, entry.cve_id)
            assert not at.exception, (page, entry.cve_id, [e.value for e in at.exception])
            texts.append(_screen_text(at))
    for cve, row in private_rows:
        at = _select_row(_run("views/candidates.py", cve), cve, row)
        assert not at.exception, [e.value for e in at.exception]
        df = at.dataframe[0].value
        assert [df.iloc[row][k] for k in ("서비스", "메서드", "Sink")] == [data.PRIVATE_TEXT] * 3, (cve, row)
        assert f":material/lock: {data.PRIVATE_DETAIL_TEXT}" in [c.value for c in at.caption], (cve, row)
        assert not any(m.value.startswith(":gray[") for m in at.markdown) and len(at.code) == 0
        texts.append(_screen_text(at))
    for cve in {c for c, _ in private_rows}:   # 같은 CVE 의 공개 행을 고른 화면도 검사
        at = _select_row(_run("views/candidates.py", cve), cve, 0)
        assert not at.exception, [e.value for e in at.exception]
        texts.append(_screen_text(at))
    shown = "\n".join(texts)
    # 보고서 미리보기(M9 공개용 report*.md) 본문이 검사한 화면 글자에 들어 있어야 함 + 내려받는 파일 내용도 함께 검사
    public_report = data.load_public_report()
    if public_report.status == "ok":
        assert public_report.markdown.strip() in shown
        shown += "\n" + "\n".join(b.decode("utf-8") for _, b in public_report.files)
    leaked = sum(1 for s in secret if s in shown) if secret else 0
    if leaked:   # 값 자체는 출력하지 않음 (L5). assert 를 쓰면 pytest 가 값을 펼쳐 보여 줌
        pytest.fail(f"비공개 값 {leaked}개 / {len(secret)}개가 화면에 나옴", pytrace=False)
    return {"private_rows": len(private_rows), "secret_values": len(secret), "leaked": leaked}


def test_no_private_candidate_leak_anywhere() -> None:
    """실제 데이터: 모든 CVE × 5페이지(탭 내용, 보고서 미리보기·다운로드 파일 포함) + 비공개·공개 행을 고른 후보 상세의 화면 글자에
    비공개 후보의 file·method·sink·snippet·note 가 한 번도 나오지 않는다. 비공개 행은 '비공개 (L5)' 로 보인다.
    예외: 원래 패치 공개 파일(patterns/·validation_result·rules/·inventory)에 이미 있는 이름 하나(method·file)만 비교에서 빼고, file:줄·snippet·note 는 항상 비교한다.
    #79(마스킹된 데이터)에서는 비교할 원본 값이 없으므로 화면 표시만 확인한다."""
    check_no_private_leak(ROOT)


# ----------------------------------------------------------------- 보고서 미리보기·다운로드 (M9 공개용)


def test_report_preview_and_download_real() -> None:
    rep = data.load_public_report()
    assert rep.status == "ok"                                   # examples/output/report 는 저장소에 있음
    raw = json.loads((ROOT / "examples/output/report" / rep.json_name).read_text(encoding="utf-8"))
    at = _run("views/report.py", "CVE-2023-40094")
    assert not at.exception, [e.value for e in at.exception]
    want = f":material/public: M9 공개용 보고서 · 대표 {len(raw['rules'])}건 전체 · {rep.md_name} (선택한 CVE 와 무관)"
    assert [c.value for c in at.caption].count(want) == 2          # 미리보기·다운로드
    assert rep.markdown.strip() in [m.value.strip() for m in at.markdown]   # 미리보기 본문
    buttons = at.get("download_button")
    assert len(buttons) == 2
    assert [b.proto.label for b in buttons] == [rep.md_name, rep.json_name]


def test_report_preview_not_public(tmp_repo: Path) -> None:
    folder = tmp_repo / "examples/output/report"
    folder.mkdir(parents=True)
    (folder / "report.md").write_text("# 비공개 원본 보고서 내용\n", encoding="utf-8")
    (folder / "report.json").write_text(json.dumps({"summary": {"public": False}}), encoding="utf-8")
    at = _run("views/report.py", "CVE-2023-40105")
    texts = [m.value for m in at.markdown]
    assert texts.count(f":gray[:material/hourglass_empty: **{data.PUBLIC_REPORT_NOT_PUBLIC}**]") == 2
    assert "# 비공개 원본 보고서 내용\n" not in texts and len(at.get("download_button")) == 0


# ----------------------------------------------------------------- 팀원 PR 평가 결과 (#81 회고 · #65 도달성 · #71 grep)

PR_RESULTS = {   # 이름 → 저장소 파일 (#81·#65·#71 병합으로 main 에 있음)
    "retro": "evaluation/retro/result.json",
    "reach": "evaluation/reach/result.json",
    "baseline": "evaluation/baseline/result.json",
}


def _copy_from_worktree(root: Path, path: str) -> bytes:
    """작업 트리의 파일을 tmp 루트 같은 위치에 복사 (원격 브랜치를 읽지 않음, 없으면 실패)."""
    src = ROOT / path
    assert src.is_file(), f"{path} 가 작업 트리에 없음"
    (root / path).parent.mkdir(parents=True, exist_ok=True)
    (root / path).write_bytes(src.read_bytes())
    return src.read_bytes()


def _copy_pr_results(root: Path) -> dict[str, dict]:
    """세 result.json 을 작업 트리에서 tmp 에 복사 (값은 이 파일에서 꺼내 비교)."""
    return {name: json.loads(_copy_from_worktree(root, path)) for name, path in PR_RESULTS.items()}


def _with_real_outputs(root: Path) -> None:
    """tmp 루트에 실제 examples/output·patterns·sources 복사 (evaluation.json·후보·라벨이 있는 상태로 화면 확인)."""
    for name in ("examples/output", "patterns", "sources"):
        shutil.copytree(ROOT / name, root / name, dirs_exist_ok=True)


def _frame_with(at: AppTest, column: str, first: str | None = None):
    for d in at.dataframe:
        df = d.value
        if column in df.columns and (first is None or (len(df) and df.iloc[0, 0] == first)):
            return df
    raise AssertionError(f"{column} 표 없음")


def test_pr_results_missing_show_waiting_text(tmp_repo: Path) -> None:
    _with_real_outputs(tmp_repo)          # evaluation.json 은 있고 세 결과 파일만 없음
    at = _run("views/report.py", "CVE-2023-40094")
    assert not at.exception, [e.value for e in at.exception]
    md = [m.value for m in at.markdown]
    for text in (data.RETRO_NONE, data.REACH_NONE, data.BASELINE_NONE):
        assert f":gray[:material/hourglass_empty: **{text}**]" in md
    ov = [m.value for m in _run("views/overview.py", "CVE-2023-40094").markdown]
    assert f":gray[:material/hourglass_empty: **{data.RETRO_NONE}**]" in ov


def test_pr_results_loaders(tmp_path: Path) -> None:
    assert (data.load_retro(tmp_path), data.load_reach_summary(tmp_path), data.load_baseline(tmp_path)) == (None,) * 3
    raw = _copy_pr_results(tmp_path)
    assert data.load_retro(tmp_path) == raw["retro"]
    assert data.load_reach_summary(tmp_path) == raw["reach"]
    assert data.load_baseline(tmp_path) == raw["baseline"]


def test_pr_results_tables_match_files(tmp_repo: Path) -> None:
    _with_real_outputs(tmp_repo)
    raw = _copy_pr_results(tmp_repo)
    at = _run("views/report.py", "CVE-2023-40094")
    assert not at.exception, [e.value for e in at.exception]
    md = [m.value for m in at.markdown]
    assert not any(t in " ".join(md) for t in (data.RETRO_NONE, data.REACH_NONE, data.BASELINE_NONE))
    rs, cs, bs = raw["retro"]["summary"], raw["reach"]["summary"], raw["baseline"]["summary"]
    # 회고 검증
    retro = dict(zip(*_frame_with(at, "값", "규칙 시점 revision")[["항목", "값"]].T.values))
    assert retro["규칙 시점 revision"] == rs["old_revision"][:12] and retro["LLM 사용"] == str(rs["llm"])
    assert retro["이후 공지 CVE 수"] == str(rs["later_cases"])
    assert retro["이후 공지 상태별"] == " · ".join(f"{k} {v}" for k, v in rs["later_status"].items())
    assert retro["일치 (method)"] == str(rs["method_matches"]) and retro["일치 (file)"] == str(rs["file_matches"])
    matches = _frame_with(at, "이후 CVE")
    assert [list(r) for r in matches.values] == [[m["rule_cve"], m["later_cve"], m["level"], m["later_status"]]
                                                 for m in rs["matches"]]
    # 도달성
    reach = dict(zip(*_frame_with(at, "값", "분석 / 전체 후보")[["항목", "값"]].T.values))
    assert reach["status 분포"] == " · ".join(f"{k} {v}" for k, v in cs["status"].items())
    assert reach["fp 분석 · 제외"] == f"{cs['fp_analyzed']} · {cs['fp_dropped']}"
    assert reach["measured_at"] == cs["measured_at"]
    # grep 비교
    base = dict(zip(*_frame_with(at, "값", "grep 결과")[["항목", "값"]].T.values))
    assert base["grep 결과"] == str(bs["grep_hits"]) and base["스캔 후보"] == str(bs["scan_candidates"])
    assert base["tp · hold · fp"] == f"{bs['tp']} · {bs['hold']} · {bs['fp']}"
    assert base["검토량 감소 (스캔 / grep)"] == data.pct(bs["review_reduction"]["scan_vs_grep"])
    rules = _frame_with(at, "grep_hits")
    assert list(rules["CVE"]) == [r["cve"] for r in raw["baseline"]["rules"]]
    assert list(rules["grep_hits"]) == [r["grep_hits"] for r in raw["baseline"]["rules"]]
    note = bs["metrics"]["grep"]["note"]
    assert any(note in (c.help or "") for c in at.caption)                 # 설명 문구는 ⓘ
    # 출처 ⓘ
    for name, path in PR_RESULTS.items():
        assert any(c.value.startswith(f":material/description: {path} · ") for c in at.caption)
    # revision 이 스캔 기준과 같으면 경고 없음 / 다르면 경고
    same = data.revision_warning(cs["aosp_revision"], data.load_scan_target(), "도달성 결과") is None
    assert (not any("도달성 결과 aosp_revision" in c.value for c in at.caption)) is same


def test_pr_results_revision_warning(tmp_repo: Path) -> None:
    _with_real_outputs(tmp_repo)
    raw = _copy_pr_results(tmp_repo)
    raw["reach"]["summary"]["aosp_revision"] = "1234567890abcdef"      # 가짜로 다르게
    (tmp_repo / "evaluation/reach/result.json").write_text(json.dumps(raw["reach"]), encoding="utf-8")
    at = _run("views/report.py", "CVE-2023-40094")
    assert any("도달성 결과 aosp_revision(12345678)" in c.value for c in at.caption)


def test_overview_retro_card_with_file(tmp_repo: Path) -> None:
    raw = _copy_pr_results(tmp_repo)
    s = raw["retro"]["summary"]
    for cve in {m["rule_cve"] for m in s["matches"]} | {"CVE-2023-40105"}:
        at = _run("views/overview.py", cve)
        assert not at.exception, [e.value for e in at.exception]
        caps = [c.value for c in at.caption]
        assert f"일치 method {s['method_matches']} · file {s['file_matches']} (규칙 {len(s['rules'])}개 전체)" in caps
        want = [[m["rule_cve"], m["later_cve"], m["level"], m["later_status"]] for m in s["matches"] if m["rule_cve"] == cve]
        if want:
            assert [list(r) for r in _frame_with(at, "이후 CVE").values] == want
        else:
            assert f"{cve} 규칙의 일치 없음" in caps


def test_no_private_leak_with_pr_results(tmp_repo: Path) -> None:
    """세 결과 파일이 있어도 check_no_private_leak 통과 (모든 CVE × 5페이지 + 비공개 행 상세 + 보고서 미리보기·다운로드)."""
    _with_real_outputs(tmp_repo)          # 실제 후보·라벨·보고서가 있는 상태
    _copy_pr_results(tmp_repo)
    shown = _screen_text(_run("views/report.py", "CVE-2023-40094"))
    assert data.RETRO_NONE not in shown and data.BASELINE_NONE not in shown   # 세 파일이 실제로 화면에 연결된 상태
    result = check_no_private_leak(tmp_repo)
    assert result["leaked"] == 0


# ----------------------------------------------------------------- #83 라벨 일치도 문서 (evaluation/candidate-labeling/README.md)

LABEL_AGREEMENT_PATH = "evaluation/candidate-labeling/README.md"   # #83 병합으로 main 에 있음


def _copy_label_agreement(root: Path) -> str:
    return _copy_from_worktree(root, LABEL_AGREEMENT_PATH).decode("utf-8").replace("\r\n", "\n")


def _expected_kappa_text(root: Path) -> str:
    """주 지표 줄 κ 뒤에 올 글자를 표시 규칙 순서대로 파일에서 계산:
    evaluation.json kappa → #83 result.json 3분류 κ → #83 README → '– (#83)'."""
    ev = json.loads((root / "examples/output/evaluation/evaluation.json").read_text(encoding="utf-8"))
    if ev.get("kappa") is not None:
        return f" {ev['kappa']}"
    result_path = root / "evaluation/candidate-labeling/result.json"
    if result_path.is_file():
        k = json.loads(result_path.read_text(encoding="utf-8"))["agreement"]["three_class"].get("cohen_kappa")
        if k is not None:
            return f" {k} (#83)"
    if (root / "evaluation/candidate-labeling/README.md").is_file():
        return ": 라벨 일치도 탭 (#83)"
    return " – (#83)"


def _kappa_line(at: AppTest) -> str:
    return next(c.value for c in at.caption if c.value.startswith("주 지표 Track A+B"))


def test_label_agreement_missing(tmp_repo: Path) -> None:
    _with_real_outputs(tmp_repo)
    assert data.load_label_agreement(tmp_repo) is None
    at = _run("views/report.py", "CVE-2023-40094")
    assert f":gray[:material/hourglass_empty: **{data.LABEL_AGREEMENT_NONE}**]" in [m.value for m in at.markdown]
    ev = json.loads((tmp_repo / "examples/output/evaluation/evaluation.json").read_text(encoding="utf-8"))
    if ev.get("kappa") is None:
        assert _kappa_line(at).endswith("κ – (#83)")


def test_label_agreement_shown_as_is(tmp_repo: Path) -> None:
    _with_real_outputs(tmp_repo)
    doc = _copy_label_agreement(tmp_repo)
    assert data.load_label_agreement(tmp_repo) == doc
    at = _run("views/report.py", "CVE-2023-40094")
    assert not at.exception, [e.value for e in at.exception]
    cap = next(c for c in at.caption if c.value == ":material/description: evaluation/candidate-labeling/README.md · #83")
    assert cap.help == data.LABEL_AGREEMENT_HELP
    assert doc.strip() in [m.value.strip() for m in at.markdown]          # 문서 그대로 (표로 다시 만들지 않음)
    assert data.LABEL_AGREEMENT_NONE not in " ".join(m.value for m in at.markdown)
    ev = json.loads((tmp_repo / "examples/output/evaluation/evaluation.json").read_text(encoding="utf-8"))
    if ev.get("kappa") is None:
        assert _kappa_line(at).endswith("κ: 라벨 일치도 탭 (#83)")


def test_no_private_leak_with_label_agreement(tmp_repo: Path) -> None:
    """#83 문서가 있어도 check_no_private_leak 통과."""
    _with_real_outputs(tmp_repo)
    doc = _copy_label_agreement(tmp_repo)
    assert doc.strip() in _screen_text(_run("views/report.py", "CVE-2023-40094"))
    assert check_no_private_leak(tmp_repo)["leaked"] == 0


# ----------------------------------------------------------------- 유출 검사가 원본 id 를 실제로 잡는지 (#84 나연 리뷰)

OLD_REPORT_COMMIT = "0275ba7"   # #79 마스킹 전 후보로 만든 공개용 보고서가 들어 있던 커밋


def test_leak_check_catches_original_ids_in_old_report(tmp_repo: Path) -> None:
    """예전 공개용 보고서(원본 tp·hold id 가 남아 있음)와 그때 labels·candidates 로 돌리면 검사가 실패해야 한다.
    값은 출력하지 않고 개수만 (L5)."""
    has_commit = subprocess.run(["git", "-C", str(ROOT), "cat-file", "-e", f"{OLD_REPORT_COMMIT}^{{commit}}"],
                                capture_output=True).returncode == 0
    if not has_commit:   # 이 커밋이 있던 feature/m10-dashboard-2 브랜치가 지워져 새 클론에는 없음 (#97 나연 리뷰)
        pytest.skip(f"{OLD_REPORT_COMMIT} 커밋 없음: git fetch origin pull/84/head 후 실행")
    _with_real_outputs(tmp_repo)
    out = tmp_repo / "examples/output"
    for path in ("examples/output/labels.json", "examples/output/candidates.json",
                 "examples/output/CVE-2023-40094/candidates.json", "examples/output/CVE-2023-40109/candidates.json",
                 "examples/output/report/report_public.json", "examples/output/report/report_public.md"):
        res = subprocess.run(["git", "-C", str(ROOT), "show", f"{OLD_REPORT_COMMIT}:{path}"], capture_output=True)
        assert res.returncode == 0, f"{OLD_REPORT_COMMIT}:{path} 를 읽을 수 없음"   # 이 저장소 이력의 커밋 (원격 아님)
        (tmp_repo / path).write_bytes(res.stdout)
    labels = json.loads((out / "labels.json").read_text(encoding="utf-8"))["labels"]
    original = [k for k, v in labels.items() if v.get("label") != "fp" and ":masked-" not in k]
    assert original                                                     # 예전 데이터에는 원본 id 가 있음
    report_text = "\n".join((out / "report" / n).read_text(encoding="utf-8")
                            for n in ("report_public.json", "report_public.md"))
    assert sum(i in report_text for i in original) == len(original)     # 예전 보고서에 원본 id 가 남아 있음
    with pytest.raises(pytest.fail.Exception) as e:
        check_no_private_leak(tmp_repo)
    assert "비공개 값" in str(e.value) and not any(i in str(e.value) for i in original)   # 메시지에 값 없음


LABEL_RESULT_PATH = "evaluation/candidate-labeling/result.json"


def _copy_label_result(root: Path) -> dict:
    return json.loads(_copy_from_worktree(root, LABEL_RESULT_PATH))


def test_label_agreement_result_table(tmp_repo: Path) -> None:
    """result.json 이 있으면 숫자는 그 파일에서 표로, README 는 '문서 보기' 안에. κ 줄은 result.json 값 (#83)."""
    _with_real_outputs(tmp_repo)
    raw = _copy_label_result(tmp_repo)
    doc = _copy_label_agreement(tmp_repo)
    assert data.load_label_agreement_result(tmp_repo) == raw
    at = _run("views/report.py", "CVE-2023-40094")
    assert not at.exception, [e.value for e in at.exception]
    three, binary = raw["agreement"]["three_class"], raw["agreement"]["binary_positive_vs_fp"]
    table = _frame_with(at, "3분류 (tp·hold·fp)").set_index("항목")
    assert table.loc["독립 라벨 대상 수", "3분류 (tp·hold·fp)"] == str(raw["agreement"]["scope"])
    assert table.loc["일치 수", "3분류 (tp·hold·fp)"] == str(three["exact_agreement"]["count"])
    assert table.loc["Pₒ (관측 일치도)", "3분류 (tp·hold·fp)"] == str(three["exact_agreement"]["rate"])
    assert table.loc["Pₑ (우연 일치도)", "3분류 (tp·hold·fp)"] == str(three["expected_agreement"])
    assert table.loc["Cohen's κ", "3분류 (tp·hold·fp)"] == str(three["cohen_kappa"])
    assert table.loc["Cohen's κ", "2분류 (tp·hold vs fp)"] == str(binary["cohen_kappa"])
    counts = _frame_with(at, "total").set_index("구분")
    for group, v in raw["counts"].items():
        assert [counts.loc[group, k] for k in ("tp", "hold", "fp", "total")] == [v["tp"], v["hold"], v["fp"], v["total"]]
    assert counts.loc["라벨러 B (독립 라벨 대상)", "hold"] == three["B_counts"]["hold"]
    assert _kappa_line(at).endswith(f"κ {three['cohen_kappa']} (#83)")
    assert [e.label for e in at.expander] == ["문서 보기 (evaluation/candidate-labeling/README.md)"]
    assert doc.strip() in [m.value.strip() for m in at.markdown]
    # aosp_revision 은 '<브랜치>@<해시>' 형식 → @ 뒤 해시로 스캔 기준과 비교
    rev = raw["snapshot"]["aosp_revision"].rsplit("@", 1)[-1]
    assert data.label_agreement_revision(raw) == rev
    same = data.revision_warning(rev, data.load_scan_target(), "라벨 일치도 결과") is None
    assert (not any("라벨 일치도 결과 aosp_revision" in c.value for c in at.caption)) is same


def test_label_agreement_result_revision_warning(tmp_repo: Path) -> None:
    _with_real_outputs(tmp_repo)
    raw = _copy_label_result(tmp_repo)
    raw["snapshot"]["aosp_revision"] = "android99-fake@1234567"          # 가짜로 다르게
    (tmp_repo / LABEL_RESULT_PATH).write_text(json.dumps(raw), encoding="utf-8")
    at = _run("views/report.py", "CVE-2023-40094")
    assert any("라벨 일치도 결과 aosp_revision(1234567)" in c.value for c in at.caption)


def test_no_private_leak_with_label_result(tmp_repo: Path) -> None:
    _with_real_outputs(tmp_repo)
    _copy_label_result(tmp_repo)
    _copy_label_agreement(tmp_repo)
    assert check_no_private_leak(tmp_repo)["leaked"] == 0


def test_no_merge_pending_text_on_real_screens() -> None:
    """병합된 결과 파일이 모두 있으므로 실제 데이터 화면 어디에도 '병합 후 연결' 문구가 없음
    (모든 CVE × 5페이지 + 후보가 있는 CVE 의 행 선택 상세)."""
    for path in (*PR_RESULTS.values(), LABEL_RESULT_PATH, LABEL_AGREEMENT_PATH):
        assert (ROOT / path).is_file(), path
    texts = [_screen_text(_run(page, e.cve_id)) for e in data.load_cve_list() for page in PAGES]
    for e in data.load_cve_list():
        if data.load_candidates(e.cve_id):
            texts.append(_screen_text(_select_row(_run("views/candidates.py", e.cve_id), e.cve_id, 0)))
    found = sum(t.count("병합 후 연결") for t in texts)
    assert found == 0, f"'병합 후 연결' {found}곳"


# ----------------------------------------------------------------- 발표 화면 크기 (1440×765 · 1440×900)


VIEWPORTS = (765, 900)   # 발표 노트북 1440×765 (DPR 2), 기본 1440×900


def _tab_heights(at: AppTest) -> list[int]:
    """화면에 있는 st.tabs 의 고정 높이(px), 위에서부터."""
    from streamlit.testing.v1.element_tree import Block
    out: list[int] = []

    def walk(node) -> None:
        if isinstance(node, Block) and node.type == "tab_container":
            out.append(node.proto.height_config.pixel_height)
        for child in getattr(node, "children", {}).values():
            walk(child)

    walk(at.main)
    return out


@pytest.mark.parametrize("cve", ["CVE-2023-40094", "CVE-2023-40109", "CVE-2023-21244"])
@pytest.mark.parametrize("page", list(PAGES))
def test_pages_follow_viewport_height(page: str, cve: str) -> None:
    """창 높이 765·900 둘 다 예외 없음. 아래 여백을 줄였으므로(paddingBottom) 765 에서도 900 과 같은 높이,
    900 보다 큰 창(1000)에서는 바깥 탭이 늘어난 만큼(100px) 커진다."""
    heights = {}
    for vp in (*VIEWPORTS, 1000):
        at = _run(page, cve, viewport=vp)
        assert not at.exception, (vp, [e.value for e in at.exception])
        heights[vp] = _tab_heights(at)
    assert heights[765] == heights[900], heights
    assert heights[1000][0] - heights[900][0] == 1000 - 900, heights


def test_viewport_default_is_smallest() -> None:
    """창 높이를 아직 모르면(첫 화면·AppTest) 가장 작은 765 기준으로 그려 페이지가 넘치지 않게."""
    at_default, at_765 = _run("views/candidates.py", "CVE-2023-40094"), _run("views/candidates.py", "CVE-2023-40094", 765)
    assert _tab_heights(at_default) == _tab_heights(at_765)


# ----------------------------------------------------------------- 변종 후보: 점수 · 라벨 판정 기준표


def _caption_with(at: AppTest, text: str):
    return next(c for c in at.caption if c.value.startswith(text))


def test_candidate_score_dash_without_ranking() -> None:
    """ranked_candidates.json(M7) 이 없으면 candidates.json 의 score(0.0 = 순위 안 매김)를 '–' 로. 개수는 파일에서 셈."""
    cve = "CVE-2023-40094"
    folder = ROOT / "examples/output" / cve
    assert not (folder / "ranked_candidates.json").exists()
    cands = json.loads((folder / "candidates.json").read_text(encoding="utf-8"))["candidates"]
    at = _run("views/candidates.py", cve)
    scores = list(at.dataframe[0].value["점수"])
    assert scores == [data.SCORE_NONE] * len(cands)
    assert {c["score"] for c in cands} == {0.0}   # 파일 값은 그대로 (화면만 '–')
    cap = _caption_with(at, f"후보 {len(cands)}개")
    assert data.RANKING_NOTE in cap.help and data.RANKING_NOTE == "M7 순위 결과 미반영 (#93)"


def test_candidate_score_from_ranked_file(tmp_repo: Path) -> None:
    """ranked_candidates.json 이 있으면 그 파일의 score 를 그대로 (연결 지점). ⓘ 에 '미반영' 문구 없음."""
    _fake_candidates_with_labels(tmp_repo)
    folder = tmp_repo / "examples/output/CVE-2023-40105"
    ranked = json.loads((folder / "candidates.json").read_text(encoding="utf-8"))
    for c, score in zip(ranked["candidates"], (0.83, 0.21)):
        c["score"] = score
    (folder / "ranked_candidates.json").write_text(json.dumps(ranked), encoding="utf-8")
    at = _run("views/candidates.py", "CVE-2023-40105")
    assert list(at.dataframe[0].value["점수"]) == [c["score"] for c in ranked["candidates"]]
    assert data.RANKING_NOTE not in (_caption_with(at, "후보 ").help or "")


def test_label_column_help_is_limitations_table() -> None:
    """'라벨' 열 머리 ⓘ = docs/limitations.md 라벨 판정 기준표의 표 줄 그대로 (머리 줄 + tp·fp·hold)."""
    doc = (ROOT / "docs/limitations.md").read_text(encoding="utf-8").splitlines()
    want = [next(line for line in doc if line.startswith(f"| `{lab}` |")) for lab in ("tp", "fp", "hold")]
    head = doc[doc.index(next(line for line in doc if line.startswith("## 라벨 판정 기준표"))) + 2]
    at = _run("views/candidates.py", "CVE-2023-40094")
    help_text = json.loads(at.dataframe[0].proto.columns)["라벨"]["help"]
    assert help_text.splitlines() == [head, "| --- | --- |", *want]


def test_padding_bottom_matches_reclaimed_height() -> None:
    """config.toml paddingBottom 과 ui.PADDING_BOTTOM 이 같고, 줄인 여백이 765·900 차이(135px)와 같다."""
    import tomllib
    from aosp1day.dashboard import ui
    theme = tomllib.loads((ROOT / ".streamlit/config.toml").read_text(encoding="utf-8"))["theme"]
    assert theme["paddingBottom"] == f"{ui.PADDING_BOTTOM}px"
    assert ui.PADDING_RECLAIMED == ui.VIEWPORT_DESIGN - ui.VIEWPORT_MIN == 135


def test_views_draw_tables_through_ui_table() -> None:
    """표는 ui.table 로만 그린다: st.dataframe 의 크기 조절 손잡이(right:-10px)가 고정 높이 탭에
    가로 스크롤을 만들어 화면이 옆으로 밀리던 문제(보고서 > 평가 결과·변종 후보) 재발 방지. 실제 측정은 README."""
    views = ROOT / "aosp1day/dashboard/views"
    direct = {p.name: p.read_text(encoding="utf-8").count("st.dataframe(") for p in sorted(views.glob("*.py"))}
    assert all(n == 0 for n in direct.values()), direct
    from aosp1day.dashboard import ui
    assert ui.TABLE_EDGE >= 10


# ----------------------------------------------------------------- 상태 버튼 ↔ 선택한 CVE (#93 B안)


def _status_buttons(at: AppTest):
    return at.get("button_group")[0]


def _first_with(status: str) -> str:
    """상태 버튼이 고를 CVE: CVE 목록(data.load_cve_list 순서)에서 그 상태를 가진 첫 CVE."""
    return next(e.cve_id for e in data.load_cve_list() if status in e.status_values)


def _changed_notes(at: AppTest) -> list[str]:
    return [c.value for c in at.caption if "로 바뀜" in c.value]


def test_status_button_switches_cve_to_first_of_status() -> None:
    """선택한 CVE 가 그 상태가 아니면 그 상태의 첫 CVE 로 바뀌고 'CVE-… 로 바뀜' 한 줄."""
    at = _run("views/overview.py", "CVE-2023-40105")          # READY
    _status_buttons(at).set_value("HISTORICAL").run()
    want = _first_with("HISTORICAL")
    assert at.session_state["cve_id"] == want
    assert _changed_notes(at) == [f":material/swap_horiz: {want} 로 바뀜"]
    assert "HISTORICAL" in next(c.help for c in at.caption if "로 바뀜" in c.value)
    at.run()                                                  # 다음 실행에서는 문구가 사라짐
    assert _changed_notes(at) == [] and at.session_state["cve_id"] == want


def test_status_button_keeps_cve_of_same_status_and_all() -> None:
    """이미 그 상태인 CVE 는 그대로, '전체' 는 CVE 를 바꾸지 않음."""
    at = _run("views/overview.py", "CVE-2023-40109")          # READY (첫 READY 아님)
    assert _first_with("READY") != "CVE-2023-40109"
    _status_buttons(at).set_value("READY").run()
    assert at.session_state["cve_id"] == "CVE-2023-40109" and _changed_notes(at) == []
    _status_buttons(at).set_value("EXCLUDED").run()
    moved = at.session_state["cve_id"]
    assert moved == _first_with("EXCLUDED")
    _status_buttons(at).set_value("전체").run()
    assert at.session_state["cve_id"] == moved and _changed_notes(at) == []


def test_picking_cve_sets_status_button() -> None:
    """팝오버에서 CVE 를 고르면 상태 버튼이 그 CVE 의 상태로. 상태가 둘인 48549 는 '전체'."""
    at = _run("views/overview.py", "CVE-2023-40105")
    at.radio[0].set_value("CVE-2023-40091").run()            # '전체' 목록에서 고름
    assert at.session_state["cve_id"] == "CVE-2023-40091"
    assert _status_buttons(at).value == "EXCLUDED"
    entry = {e.cve_id: e for e in data.load_cve_list()}["CVE-2025-48549"]
    assert len(set(entry.status_values)) == 2                # 두 파일에 다른 상태 (파일에서 확인)
    _status_buttons(at).set_value("NEEDS_WORK").run()
    at.radio[0].set_value("CVE-2025-48549").run()
    assert at.session_state["cve_id"] == "CVE-2025-48549" and _status_buttons(at).value == "전체"


def test_status_and_cve_kept_across_pages() -> None:
    """버튼으로 바뀐 CVE 와 버튼 상태가 페이지를 옮겨도 그대로."""
    at = _run("views/overview.py", "CVE-2023-40105")
    _status_buttons(at).set_value("NEEDS_WORK").run()
    want = _first_with("NEEDS_WORK")
    for page in ("views/rules.py", "views/candidates.py", "views/report.py"):
        at.switch_page(page).run()
        assert not at.exception, [e.value for e in at.exception]
        assert at.session_state["cve_id"] == want and _status_buttons(at).value == "NEEDS_WORK"
