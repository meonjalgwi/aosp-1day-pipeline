"""보고서 — eval.json 상세 · 보고서 미리보기 · 다운로드 (D-9)."""

from __future__ import annotations

import streamlit as st

from aosp1day.dashboard import ui

tabs = st.tabs(['평가 결과', '보고서 미리보기', '다운로드'], height=560)
for tab in tabs:
    with tab:
        ui.empty_state("화면 준비 중", "3단계는 틀만 만듭니다. 내용은 다음 단계에서 채웁니다.")
