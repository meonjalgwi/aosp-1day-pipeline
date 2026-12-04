"""탐지 규칙 — 규칙 원문 + 차분 검증 ①②③ (D-5)."""

from __future__ import annotations

import streamlit as st

from aosp1day.dashboard import ui

tabs = st.tabs(['규칙 원문', '탐지 위치', '원본 JSON'], height=560)
for tab in tabs:
    with tab:
        ui.empty_state("화면 준비 중", "3단계는 틀만 만듭니다. 내용은 다음 단계에서 채웁니다.")
