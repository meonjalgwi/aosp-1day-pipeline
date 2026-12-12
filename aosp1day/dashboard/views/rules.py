"""탐지 규칙 — 규칙 원문 / 탐지 위치(차분 검증 ①②③) / 원본 JSON (D-5).

<산출물 폴더>/<CVE>/rules/*.scm·*.json 과 validation_result.json 을 읽는다 (data.load_rule_result).
줄 번호는 validation_result 값만 쓴다: before.hits = 패치 전 코드, after.hits = 패치 후 코드.
"""

from __future__ import annotations

import json

import pandas as pd
import streamlit as st

from aosp1day.dashboard import data, ui

# 높이 px 는 1440×900 기준. 발표 노트북(1440×765)까지는 그대로, 900 보다 큰 창에서는 ui.vh 가 늘린다.
TAB_HEIGHT = ui.vh(560)
SCM_HEIGHT = ui.vh(300)        # .scm 코드 칸. 넘치면 칸 안에서만 스크롤
JSON_HEIGHT = ui.vh(470)       # 원본 JSON 칸
HIT_COLUMNS = ("file", "method", "line", "api", "snippet", "reason", "target_id")
N_HELP = "WARN 기준 N값은 아직 정하지 않음 (docs/design.md 차분 검증 N값)"

entry = ui.current_cve()
result = ui.rule_result(entry.cve_id) if entry else None


def _missing() -> None:
    ui.missing_note("탐지 규칙", entry.cve_id if entry else None)


def _ids(ids: list[str]) -> str:
    return ", ".join(ids) if ids else "–"


def _rule_tab(r: data.RuleResult) -> None:
    st.markdown(f":gray[rule_id] {r.rule_id or '–'} · :gray[template_id] {r.template_id or '–'} · "
                f":gray[판정] {ui.verdict_text(r.status)}")
    if r.status != "PASS":
        st.caption(f"reason: {r.reason or '–'}")
    scm = [f for f in r.rule_files if f.kind == "scm"]
    if not scm:
        st.caption("–")
    for f in scm:
        st.caption(f"rules/{f.name}")
        st.code(f.text, language=None, height=SCM_HEIGHT)   # 원문 그대로 (수정·발췌 없음)


def _hits(title: str, side: str, hits: list[dict]) -> None:
    st.markdown(f"**{title}** :gray[· {data.line_basis(side)}]")
    if not hits:
        st.caption("없음 (0건)")
        return
    rows = [{k: data.display_path(h.get(k, "")) for k in HIT_COLUMNS} for h in hits]   # 절대 경로는 화면에서만 상대 경로로
    st.dataframe(pd.DataFrame(rows, columns=list(HIT_COLUMNS)), hide_index=True, height="auto")


def _locations_tab(r: data.RuleResult) -> None:
    with st.container(border=True, gap="small"):
        st.markdown(f"**① 패치 전 대상 탐지** {r.before_target_hits} / {len(r.expected_target_ids)} · "
                    f":gray[matched_target_ids] {_ids(r.before_matched_target_ids)}")
        st.markdown(f"**② 패치 후 대상 미탐지** :gray[target_hits] {r.after_target_hits} · "
                    f":gray[matched_target_ids] {_ids(r.after_matched_target_ids)}")
        st.markdown(f"**③ 패치 후 다른 위치** {r.other.label}")
        st.markdown(f":gray[{r.other.limit_label}]", help=N_HELP)
    st.caption(
        f"분석 한계 · analysis_scope {r.analysis_scope or '–'} · "
        f"path_sensitive {json.dumps(r.path_sensitive)} · caller_guard_checked {json.dumps(r.caller_guard_checked)}"
    )
    _hits("패치 전 탐지 (before.hits)", "before", r.before_hits)
    _hits("패치 후 탐지 (after.hits)", "after", r.after_hits)


def _rule_json(text: str):
    """규칙 .json 을 화면용으로: 절대 경로 문자열만 상대 경로로 바꾼 사본 (파일은 그대로)."""
    try:
        return data.mask_abs_paths(json.loads(text))
    except ValueError:
        return text


def _json_tab(r: data.RuleResult) -> None:
    """원문 표시. 단, 로컬 절대 경로(--output-root 를 절대 경로로 준 경우)는 화면에 내보내지 않는다 (#54)."""
    rule_json = [f for f in r.rule_files if f.kind == "json"]
    left, right = st.columns(2, gap="small")
    with left:
        for f in rule_json:
            st.caption(f"rules/{f.name}")
            with st.container(height=JSON_HEIGHT, border=True):
                st.json(_rule_json(f.text))
        if not rule_json:
            st.caption("–")
    with right:
        st.caption("validation_result.json")
        with st.container(height=JSON_HEIGHT, border=True):
            st.json(data.mask_abs_paths(r.raw))


rule_tab, loc_tab, json_tab = st.tabs(["규칙 원문", "탐지 위치", "원본 JSON"], height=TAB_HEIGHT)
for tab, render in ((rule_tab, _rule_tab), (loc_tab, _locations_tab), (json_tab, _json_tab)):
    with tab:
        if result is None:
            _missing()
        else:
            render(result)
