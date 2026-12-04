"""개요 — 숫자 카드 자리 + 회고 평가 요약, 탭: 패치 정보 / diff (D-1·D-3·D-4).

숫자 카드 줄(#54: 수정 유형 · 규칙 판정 · 변종 후보 수 · 판정 진행률)은 카드 범위를 팀에 확인 중이라
이번에는 자리만 둔다.
"""

from __future__ import annotations

import streamlit as st

from aosp1day.dashboard import data, ui

EMPTY = "–"
TAB_HEIGHT = 420

entry = ui.current_cve()

# --------------------------------------------------------------------------- 숫자 카드 자리
with ui.card("숫자 카드", key="kpi_placeholder"):
    st.caption(":material/hourglass_empty: 화면 준비 중 · 카드 범위를 팀에 확인한 뒤 채웁니다.")


ROW_HEIGHTS = (170, 96)   # 1행(취약 메서드 목록이 길 수 있음) / 2행. 넘치면 칸 안에서만 스크롤


def _cell(label: str, value: str, help: str | None = None, height: int = 96) -> None:
    """정보 칸: 회색 작은 이름 + 값. 값이 없으면 '–'. 높이 고정, 넘치면 칸 안에서 스크롤."""
    with st.container(border=True, height=height):
        st.caption(label)
        st.markdown(value or EMPTY, help=help)


def _patch_info(e: data.CveEntry) -> None:
    if not e.advisory:
        st.caption(":material/info: advisory 는 PR #57 병합 후 표시")
    note = data.bulletin_note(e)
    cells = [
        ("컴포넌트", e.component, None),
        ("취약 메서드", "  \n".join(e.changed_methods), None),
        ("유형", e.pattern_type, None),
        ("영향 버전", ", ".join(e.affected_versions), None),
        ("검사 분류", e.guard_type, None),
        ("공지", e.bulletin, note),
        ("취약점 종류", e.advisory_type, None),
        ("심각도", e.severity, None),
    ]
    for row, height in zip((cells[:4], cells[4:]), ROW_HEIGHTS):
        with st.container(horizontal=True, gap="small"):
            for label, value, help in row:
                _cell(label, value, help, height)


# --------------------------------------------------------------------------- 탭 + 회고 평가 요약
left, right = st.columns([2, 1], gap="small")

with left:
    info_tab, diff_tab = st.tabs(["패치 정보", "diff"], height=TAB_HEIGHT)
    with info_tab:
        if entry is None:
            ui.empty_state("CVE 목록 없음")
        else:
            _patch_info(entry)
    with diff_tab:
        ui.empty_state("화면 준비 중", "3단계는 틀만 만듭니다. 내용은 다음 단계에서 채웁니다.")

with right:
    with ui.card(
        "회고 평가 요약",
        subtitle="과거 스냅샷 후보가 이후 공지 패치와 일치하는지 (M11)",
        height=TAB_HEIGHT + 46,
        key="retro_summary",
    ):
        if ui.eval_result() is None:
            ui.empty_state("평가 전", "eval.json 이 아직 생성되지 않았습니다.")
        else:
            # eval.json 형식은 M11 에서 확정 전. 값을 추측해 표시하지 않는다.
            ui.empty_state("화면 준비 중", "eval.json 형식 확정 후 연결합니다.")
