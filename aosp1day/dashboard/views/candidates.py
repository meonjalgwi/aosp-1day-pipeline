"""변종 후보 — 후보 목록 (D-7).

ranked_candidates.json(M7) 우선, 없으면 candidates.json(M6) 을 읽는다 (data.load_candidates).
열과 design.md §2 필드의 대응·남은 일(배지 5종·superseded, LLM 검토, 라벨 저장)은 data.CANDIDATE_COLUMNS 주석 참고.
라벨은 examples/output/labels.json (data.load_labels), 판정 기준표는 '라벨' 열 머리 ⓘ (docs/limitations.md L4 그대로).
점수는 M7 순위 결과(ranked_candidates.json)가 있을 때만, 없으면 '–' (data.SCORE_NONE).
비공개 후보(tp·hold·라벨 없음, #79 마스킹)는 서비스·메서드·Sink 를 '비공개 (L5)' 로 (data.is_private).
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from aosp1day.dashboard import data, ui

# 높이 px 는 1440×900 기준. 발표 노트북(1440×765)까지는 그대로, 900 보다 큰 창에서는 ui.vh 가 늘린다.
TAB_HEIGHT = ui.vh(540)   # 위에 스캔 기준 줄이 있어 560 → 540
TABLE_HEIGHT = ui.vh(230, 0.5)   # 후보가 많으면 표 안에서만 스크롤 (아래 후보 상세 칸 자리를 남김)
DETAIL_HEIGHT = ui.vh(210, 0.5)  # 후보 상세 칸. 넘치면 이 칸 안에서만 스크롤
TABLE_KEY = "candidate_table"

entry = ui.current_cve()
candidates = ui.candidates(entry.cve_id) if entry else None
processing = ui.processing(entry.cve_id) if entry else None
labels_doc = ui.labels()
columns = list(data.CANDIDATE_COLUMNS)
ranked = any(data.is_ranked(c) for c in candidates or [])   # 읽어 온 후보의 source 로 (data.is_ranked)
COLUMN_CONFIG = {
    "fp 사유": st.column_config.TextColumn("fp 사유", help=data.fp_reason_help(labels_doc) or None),
    # 라벨 판정 기준표: docs/limitations.md L4 표를 문서 그대로 (라벨 저장 기능은 없음)
    "라벨": st.column_config.TextColumn("라벨", help=ui.label_criteria() or None),
}


def _table_help() -> str:
    """후보 수 캡션 ⓘ: 공개 기준·라벨러 + (순위 결과가 없으면) 점수가 '–' 인 이유."""
    lines = [data.labels_note(labels_doc)]
    if not ranked:
        lines.append(f"- 점수 '{data.SCORE_NONE}': {data.RANKING_NOTE} — {data.RANKING_SCOPE}")
    return "\n".join(x for x in lines if x)


def _header_only() -> None:
    """후보 0개: 열 머리만. st.dataframe·st.table 은 빈 표에 'empty' 글자를 넣고 높이를 줄여도 남아서
    markdown 표(머리 줄만)로 그린다."""
    st.markdown("| " + " | ".join(columns) + " |\n|" + " --- |" * len(columns))


_MD_SPECIAL = "\\`*_[]<>#|~$"


def _md(text: str) -> str:
    """파일 값(note 등)을 markdown 으로 해석하지 않게 특수 문자를 이스케이프."""
    return "".join("\\" + ch if ch in _MD_SPECIAL else ch for ch in text)


def _detail(c: dict | None) -> None:
    """후보 상세 (표에서 고른 행). 공개 후보(fp)만 값을 보이고, 비공개 후보는 한 줄만 (L5)."""
    with st.container(border=True, height=DETAIL_HEIGHT, key="candidate_detail"):
        if c is None:
            st.caption(":material/touch_app: 표에서 후보 행을 고르면 상세가 여기에 표시됩니다")
            return
        detail = data.candidate_detail(c, labels_doc)
        if detail is None:
            st.caption(f":material/lock: {data.PRIVATE_DETAIL_TEXT}")
            return
        for name, value in detail:
            if name == "snippet":
                st.code(value or "–", language="java", wrap_lines=True)
            else:
                shown = value if value == data.REACH_DETAIL_NONE else _md(value)   # 파일 값만 이스케이프
                st.markdown(f":gray[{name}] {shown or '–'}")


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
        st.caption("후보 0개", help=_table_help())
        _header_only()
    else:
        private = sum(data.is_private(c, labels_doc) for c in candidates)
        st.caption(f"후보 {len(candidates)}개" + (f" · 위치 {data.PRIVATE_TEXT} {private}개" if private else ""),
                   help=_table_help())
        rows = [data.candidate_row(c, labels_doc) for c in candidates]   # 점수 칸: 웹 판과 같은 is_ranked(c)
        event = ui.table(pd.DataFrame(rows, columns=columns), hide_index=True, column_config=COLUMN_CONFIG,
                             height=TABLE_HEIGHT if len(rows) > 6 else "auto", on_select="rerun",
                             selection_mode="single-row", key=f"{TABLE_KEY}_{entry.cve_id}")
        picked = list(event.selection.rows) if event is not None else []
        _detail(candidates[picked[0]] if picked and picked[0] < len(candidates) else None)
