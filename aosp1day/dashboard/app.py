"""M10. Web Dashboard — Streamlit 앱 진입점.

실행 (리포 루트에서): ``aosp1day dashboard`` 또는 ``streamlit run aosp1day/dashboard/app.py``
리포 루트의 ``.streamlit/config.toml`` 테마가 적용된다.

화면 형식 (#54 합의)
  상단 메뉴 5페이지: 개요 · 취약 패턴 · 탐지 규칙 · 변종 후보 · 보고서
  페이지 안의 요소는 st.tabs 로 나눠 1440×900 한 화면에 들어가게 한다.
  CVE 선택은 페이지 머리 아래 필터 줄 (모든 페이지 공통이라 여기서 그린다).

미리 만든 파일만 읽는다 (data.py). 쓰기 기능은 없다.
UI 구성은 Streamlit Nimbus BI 데모를 레퍼런스로 참고했고 코드는 사용하지 않았다.
"""

from __future__ import annotations

from pathlib import Path

import streamlit as st

from aosp1day.dashboard import ui

HERE = Path(__file__).resolve().parent
VIEWS = HERE / "views"

# 기본 페이지(개요)는 url_path 가 무시되고 항상 / 로 열린다.
PAGES = [
    st.Page(VIEWS / "overview.py", title="개요", icon=":material/space_dashboard:", default=True),
    st.Page(VIEWS / "patterns.py", title="취약 패턴", icon=":material/pattern:", url_path="patterns"),
    st.Page(VIEWS / "rules.py", title="탐지 규칙", icon=":material/rule:", url_path="rules"),
    st.Page(VIEWS / "candidates.py", title="변종 후보", icon=":material/manage_search:", url_path="candidates"),
    st.Page(VIEWS / "report.py", title="보고서", icon=":material/description:", url_path="report"),
]


def main() -> None:
    st.set_page_config(page_title="AOSP 1-Day 대시보드", page_icon=":material/shield:", layout="wide")
    st.logo(str(HERE / "static" / "logo.svg"), size="large")
    page = st.navigation(PAGES, position="top")
    ui.page_header(page.title, page.icon)
    ui.filter_row()
    page.run()


main()
