"""변종 후보 — 후보 목록 (D-7).

ranked_candidates.json(M7) 우선, 없으면 candidates.json(M6) 을 읽는다 (data.load_candidates).
열과 design.md §2 필드의 대응·TODO(배지 5종, 도달성, 라벨 파일)는 data.CANDIDATE_COLUMNS 주석 참고.
TODO(#54): 라벨 판정 버튼은 라벨 이름 팀 확인 전이라 만들지 않음 (labels.<라벨러>.json ↔ design.md labels.json).
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from aosp1day.dashboard import data, ui

TAB_HEIGHT = 540   # 위에 스캔 기준 줄이 있어 560 → 540 (1440×900 한 화면)
TABLE_HEIGHT = 460   # 후보가 많으면 표 안에서만 스크롤

entry = ui.current_cve()
candidates = ui.candidates(entry.cve_id) if entry else None
processing = ui.processing(entry.cve_id) if entry else None
columns = list(data.CANDIDATE_COLUMNS)


def _header_only() -> None:
    """후보 0개: 열 머리만. st.dataframe·st.table 은 빈 표에 'empty' 글자를 넣고 높이를 줄여도 남아서
    markdown 표(머리 줄만)로 그린다."""
    st.markdown("| " + " | ".join(columns) + " |\n|" + " --- |" * len(columns))


ui.scan_basis_line(entry.cve_id if entry else None)
(list_tab,) = st.tabs(["후보 목록"], height=TAB_HEIGHT)
with list_tab:
    if candidates is None:
        if processing is not None and processing.representative:
            st.caption(":material/hourglass_empty: 아직 스캔하지 않았습니다 (ranked_candidates.json / candidates.json 없음)")
        else:
            st.caption(f":material/info: 스캔 대상 아님 — {processing.text if processing else '–'}")
        _header_only()
    elif not candidates:
        st.caption("후보 0개")
        _header_only()
    else:
        st.caption(f"후보 {len(candidates)}개")
        rows = [data.candidate_row(c) for c in candidates]
        st.dataframe(pd.DataFrame(rows, columns=columns), hide_index=True,
                     height=TABLE_HEIGHT if len(rows) > 12 else "auto")
