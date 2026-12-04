"""취약 패턴 — 유형별 역할 카드 + 근거 코드 (D-6)."""

from __future__ import annotations

import streamlit as st

from aosp1day.dashboard import ui

tabs = st.tabs(['패턴', '근거 코드', '변경 메서드'], height=560)
for tab in tabs:
    with tab:
        ui.empty_state("화면 준비 중", "3단계는 틀만 만듭니다. 내용은 다음 단계에서 채웁니다.")
