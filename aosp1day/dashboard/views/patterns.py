"""취약 패턴 — 유형별 역할 카드 + 근거 코드 + 변경 메서드 (D-6).

patterns/<CVE>.json 의 vuln_pattern·analysis.changes 를 읽는다 (rule 부분은 쓰지 않음).
각 카드에는 파일에 실제로 있는 키만 표시한다. 한 칸에 항목이 여러 개면 목록으로 모두 보여 주고,
서로 다른 칸의 항목끼리 짝을 지어 연결하지 않는다 (짝 정보는 데이터에 없음).
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from aosp1day.dashboard import data, ui

# 높이 px 는 1440×900 기준. 발표 노트북(1440×765)까지는 그대로, 900 보다 큰 창에서는 ui.vh 가 늘린다.
TAB_HEIGHT = ui.vh(560)
CARD_HEIGHT = ui.vh(480)   # 탭 안 카드 높이. 항목이 많으면 카드 안에서만 스크롤

# 역할 → 카드에 표시할 키 (D-0 에서 확인한 실제 키만)
ROLE_FIELDS: dict[str, tuple[str, ...]] = {
    "source": ("file", "method", "params"),
    "guard": ("file", "method", "line", "api", "mode_effect", "snippet", "via_helper"),
    "sink": ("file", "method", "line", "call", "snippet", "reason"),
    "unsafe_api": ("file", "method", "line", "name", "argc", "snippet"),
    "safe_api": ("file", "method", "line", "name", "argc", "snippet"),
    "precondition": ("file", "method", "line", "text", "exit"),
    "target_api": ("file", "method", "line", "call", "snippet", "reason"),
}
CODE_FIELDS = {"snippet", "text"}   # 코드 상자로 보여 줄 키
# Guard 사전 v0.2(#58) 의 동작 방식. 'caller · throws' 처럼 한 줄. 두 값이 다 없으면 줄 생략 (나연 님 리뷰)
MODE_EFFECT = "mode_effect"

# 변경 메서드 표에 쓰는 analysis.changes 키
CHANGE_COLUMNS = ("id", "file", "class", "signature", "status", "pattern_type", "role", "formatting_only")

entry = ui.current_cve()
pattern = ui.pattern(entry.cve_id) if entry else None


def _missing() -> None:
    ui.missing_note("취약 패턴", entry.cve_id if entry else None)


def _value(value) -> str:
    """목록은 쉼표로. params 처럼 {type, name} 항목이면 'type name' 으로 (값은 그대로)."""
    if isinstance(value, list):
        return ", ".join(
            f"{v.get('type', '')} {v.get('name', '')}".strip() if isinstance(v, dict) else str(v) for v in value
        )
    return str(value)


def _item(item: dict, fields: tuple[str, ...], index: int, total: int) -> None:
    """항목 하나: 파일에 있는 키만, 값이 비어 있으면 줄을 생략."""
    if total > 1:
        st.caption(f"{index + 1} / {total}")
    for key in fields:
        if key == MODE_EFFECT:
            value = " · ".join(str(item[k]) for k in ("mode", "effect") if item.get(k))
            if value:
                st.markdown(f":gray[mode · effect] {value}")
            continue
        value = item.get(key)
        if value in (None, "", []):
            continue
        if key in CODE_FIELDS:
            st.code(str(value), language="java", wrap_lines=True)
        else:
            st.markdown(f":gray[{key}] {_value(value)}")


def _role_card(role: data.PatternRole, vp: dict) -> None:
    badge = ("패치가 추가", "green", ":material/add_circle:") if role.key == "guard" else None
    subtitle = ""
    if role.key == "source":
        status = (vp.get("source") or {}).get("status", "")
        subtitle = f"status: {status}" if status else ""
    elif role.key == "guard":
        types = (vp.get("guard") or {}).get("types", [])
        subtitle = f"Guard 유형: {', '.join(types)}" if types else ""
    with ui.card(role.name, subtitle=subtitle, badge=badge, height=CARD_HEIGHT, key=f"role_{role.key}"):
        basis = data.line_basis(data.LINE_SIDE.get(role.key))   # source 는 줄 번호가 없어 표시 안 함
        if basis:
            st.caption(basis)
        if not role.items:
            st.caption("–")
        for i, item in enumerate(role.items):
            _item(item, ROLE_FIELDS.get(role.key, ()), i, len(role.items))


def _pattern_tab() -> None:
    ptype, roles = data.pattern_roles(pattern)
    vp = pattern.get("vuln_pattern", {}) or {}
    if roles is None:
        st.caption(f":material/info: 지원하지 않는 패턴 유형: {ptype or '–'}")
        return
    if ptype == "API_REPLACEMENT":
        # 위험 API → 안전 API
        left, arrow, right = st.columns([10, 1, 10], vertical_alignment="center")
        with left:
            _role_card(roles[0], vp)
        with arrow:
            st.markdown(":gray[:material/arrow_forward:]", text_alignment="center")
        with right:
            _role_card(roles[1], vp)
        return
    for col, role in zip(st.columns(len(roles), gap="small"), roles):
        with col:
            _role_card(role, vp)


def _evidence_tab() -> None:
    evidence = (pattern.get("vuln_pattern", {}) or {}).get("evidence", []) or []
    if not evidence:
        st.caption("–")
        return
    for ev in evidence:
        with st.container(border=True):
            st.markdown(
                f"**{ev.get('file', '–')}:{ev.get('line', '–')}** "
                f":gray[side] {ev.get('side', '–')} · :gray[what] {ev.get('what', '–')}"
            )
            if ev.get("method"):
                st.caption(ev["method"])
            basis = data.line_basis(ev.get("side"))   # evidence 는 항목의 side 값을 그대로 따름
            if basis:
                st.caption(basis)
            st.code(ev.get("snippet", ""), language="java", wrap_lines=True)


def _changes_tab() -> None:
    changes = (pattern.get("analysis", {}) or {}).get("changes", []) or []
    if not changes:
        st.caption("–")
        return
    rows = [{k: c.get(k, "") for k in CHANGE_COLUMNS} for c in changes]
    st.dataframe(pd.DataFrame(rows, columns=list(CHANGE_COLUMNS)), hide_index=True, height="auto")


pattern_tab, evidence_tab, changes_tab = st.tabs(["패턴", "근거 코드", "변경 메서드"], height=TAB_HEIGHT)
for tab, render in ((pattern_tab, _pattern_tab), (evidence_tab, _evidence_tab), (changes_tab, _changes_tab)):
    with tab:
        if pattern is None:
            _missing()
        else:
            render()
