from __future__ import annotations

from pathlib import Path

import pytest

st_testing = pytest.importorskip("streamlit.testing.v1")
AppTest = st_testing.AppTest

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
