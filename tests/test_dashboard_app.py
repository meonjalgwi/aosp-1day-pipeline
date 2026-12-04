from __future__ import annotations

import json
import shutil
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


def _run(page: str, cve: str | None = None) -> AppTest:
    at = AppTest.from_file(str(APP), default_timeout=30)
    if cve:
        at.session_state["cve_id"] = cve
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
    """서로 다른 CVE 17개 기준. 48549 는 NEEDS_WORK·EXCLUDED 양쪽 칩에 한 번씩 센다."""
    at = _run("views/overview.py")
    seg = at.get("button_group")[0]
    assert [o.content for o in seg.proto.options] == [
        "전체 17", "READY 5", "NEEDS_WORK 7", "HISTORICAL 3", "EXCLUDED 3",
    ]
    assert any("CVE 17개" in c.value for c in at.caption)


def test_picking_cve_in_popover_updates_selection() -> None:
    at = _run("views/overview.py")
    radio = at.radio[0]
    radio.set_value("CVE-2023-40109").run()
    assert not at.exception
    assert at.session_state["cve_id"] == "CVE-2023-40109"
    assert any("CVE-2023-40109" in c.value for c in at.caption)


# ----------------------------------------------------------------- 개요: 패치 정보 탭


INFO_LABELS = ["컴포넌트", "취약 메서드", "유형", "영향 버전", "검사 분류", "공지", "취약점 종류", "심각도"]
ADVISORY_NOTE = "advisory 는 PR #57 병합 후 표시"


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

    칸 이름은 caption 으로 순서대로 8개, 값은 숫자 카드 자리 제목 바로 다음 markdown 8개.
    """
    labels = [c.value for c in at.caption if c.value in INFO_LABELS]
    assert labels == INFO_LABELS, [c.value for c in at.caption]
    md = list(at.markdown)
    start = [m.value for m in md].index("**숫자 카드**") + 1
    cells = [m for m in md[start:] if "제외 사유" not in m.value][: len(INFO_LABELS)]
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
    assert "회고 검증 기준 날짜는 PR #57 에서 정리 중" in help_text


def test_overview_placeholders() -> None:
    """숫자 카드 줄은 자리만, 회고 평가 요약은 '평가 전', diff 탭은 '화면 준비 중'. 가짜 숫자 없음."""
    at = _run("views/overview.py")
    values = [m.value for m in at.markdown]
    assert "**숫자 카드**" in values
    assert "**회고 평가 요약**" in values
    assert any("평가 전" in v for v in values)
    assert any("화면 준비 중" in c.value for c in at.caption)  # 숫자 카드 자리
    assert len(at.metric) == 0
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
    return [c.value for c in at.caption if "diff 는 READY CVE 만 제공" in c.value]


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
    assert _diff_note(at) == ["diff 는 READY CVE 만 제공 (sources/CVE-0000-0001/patch.diff)".join([":material/info: ", ""])]
    assert f"커밋 {'e' * 40}" in [c.value for c in at.caption]
    assert not any("http" in c.value for c in at.caption)
