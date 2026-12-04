"""개요 — 숫자 카드 4개 + 회고 검증 요약, 탭: 패치 정보 / diff (D-1·D-3·D-4)."""

from __future__ import annotations

import streamlit as st

from aosp1day.dashboard import ui

tabs = st.tabs(['패치 정보', 'diff'], height=560)
for tab in tabs:
    with tab:
        ui.empty_state("화면 준비 중", "3단계는 틀만 만듭니다. 내용은 다음 단계에서 채웁니다.")
