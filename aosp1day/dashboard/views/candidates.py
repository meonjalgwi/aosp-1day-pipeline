"""변종 후보 — 상태 칩 + 표 + View 서랍 배치 (D-7)."""

from __future__ import annotations

import streamlit as st

from aosp1day.dashboard import ui

tabs = st.tabs(['후보 목록'], height=560)
for tab in tabs:
    with tab:
        ui.empty_state("화면 준비 중", "3단계는 틀만 만듭니다. 내용은 다음 단계에서 채웁니다.")
