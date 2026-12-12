"""개요 — 숫자 카드 4개 + 회고 평가 요약, 탭: 패치 정보 / diff (D-1·D-3·D-4).

숫자 카드(#54 확정: 선택한 CVE 기준): 수정 유형 · 규칙 판정 · 변종 후보 수 · 판정 진행률.
값이 없으면 0 이 아니라 '스캔 전' · '규칙 없음' · '–' (#59 현아 님 리뷰).
남은 일 (D-3·D-4): 진입점 경로(call_path.json)·원인(root_cause.json, inferred) — 산출물이 없어 표시하지 않음.
"""

from __future__ import annotations

from pathlib import Path

import pandas as pd
import streamlit as st

from aosp1day.dashboard import data, ui

EMPTY = "–"
# 높이 px 는 1440×900 기준. 발표 노트북(1440×765)까지는 그대로, 900 보다 큰 창에서는 ui.vh 가 늘린다.
TAB_HEIGHT = ui.vh(405)   # 숫자 카드(보조 문구 줄 포함)가 들어가 420 → 405

entry = ui.current_cve()

# --------------------------------------------------------------------------- 숫자 카드 4개 (선택한 CVE)


def _metric(label: str, value: str, note: str | None = None, help: str | None = None) -> None:
    """테두리 숫자 카드. 보조 문구는 회색 delta (화살표·색 없음)."""
    st.metric(label, value, delta=note or None, delta_color="off", delta_arrow="off", help=help, border=True)


def _kpi_row(e: data.CveEntry | None) -> None:
    if e is None:
        return
    rule = ui.rule_result(e.cve_id)
    baseline = ui.baseline_match()
    cands = ui.candidates(e.cve_id)
    labels_doc = ui.labels()
    p = ui.processing(e.cve_id)
    with st.container(horizontal=True, gap="small"):
        _metric("수정 유형", e.pattern_type or EMPTY)
        _metric("규칙 판정", rule.status if rule and rule.status else "규칙 없음",
                baseline.label if rule and baseline else None,
                help="차분 검증 결과 (validation_result.json). 보조 문구는 기준선 정답 일치 (baselines/ground_truth.json)")
        if cands is None:
            _metric("변종 후보 수", "스캔 전" if p is not None and p.representative else EMPTY)
            _metric("판정 진행률", EMPTY)
            return
        private = sum(data.is_private(c, labels_doc) for c in cands)
        _metric("변종 후보 수", f"{len(cands)}개", f"위치 {data.PRIVATE_TEXT} {private}개" if private else None)
        counts = data.label_counts(cands, labels_doc) or {}
        labeled = sum(n for k, n in counts.items() if k in ("tp", "fp", "hold"))
        _metric("판정 진행률", f"{labeled} / {len(cands)}" if cands else EMPTY,
                " · ".join(f"{k} {counts.get(k, 0)}" for k in ("tp", "fp", "hold")) if cands else None,
                help="라벨(tp·fp·hold)이 있는 후보 / 전체 후보 (examples/output/labels.json)")


_kpi_row(entry)


# 1행(취약 메서드 목록이 길 수 있음) / 2행. 넘치면 칸 안에서만 스크롤. 탭이 줄어든 만큼 1행이 주로 나눠 가짐
ROW_HEIGHTS = (ui.vh(155, 0.5), ui.vh(96, 0.15))
# 제외 정보 상자가 위에 있을 때: 1행을 줄여 탭 높이 안에 맞춤
ROW_HEIGHTS_WITH_EXCLUSION = (ui.vh(100, 0.2), ui.vh(90, 0.15))


def _cell(label: str, value: str, help: str | None = None, height: int = 96) -> None:
    """정보 칸: 회색 작은 이름 + 값. 값이 없으면 '–'. 높이 고정, 넘치면 칸 안에서 스크롤."""
    with st.container(border=True, height=height):
        st.caption(label)
        st.markdown(value or EMPTY, help=help)


def _exclusion(s: data.StatusEntry) -> None:
    """excluded_cases.json 기록: 제외 사유(exclude_reason) + 설명(detail), 있으면 범위(scope)."""
    with st.container(border=True, gap="small"):
        reason = f"{s.reason} ({s.reason_text})" if s.reason_text else (s.reason or EMPTY)
        line = f":red-badge[:material/block: 제외] **제외 사유** {reason}"
        if s.scope:
            line += f" · :gray[범위] {s.scope}"
        st.markdown(line)
        st.caption(s.detail or EMPTY)


def _patch_info(e: data.CveEntry) -> None:
    # 맨 위 한 줄: 처리 상태와 이유 + (없으면) advisory 안내 + 최신 Android 패치 반영.
    # 같은 줄에 둬서 탭 높이를 늘리지 않는다 (줄이 넘치면 다음 줄로 접힘).
    # 이유는 코드만 쓰고 설명(hold_reason_codes / reason_codes)은 ⓘ 로 (설명이 길어 줄이 접히면 탭이 넘침).
    # EXCLUDED 이유는 바로 아래 제외 상자에 있으므로 빼서 겹치지 않게 한다.
    # 최신 Android 판정은 scripts/check_latest_patch.py 결과. 미반영 의심은 위치 없이 (L5).
    p = ui.processing(e.cve_id)
    line, line_help = p.short_without("EXCLUDED") if p else ("", "")
    latest_text, latest_help = data.latest_summary(ui.latest_check(e.cve_id), ui.scan_target())
    with st.container(horizontal=True, gap="medium"):
        if line:
            icon = ":material/check_circle:" if p.representative else ":material/info:"
            st.caption(f"{icon} 처리 상태: {line}", help=line_help or None, width="content")
        if not e.advisory:
            st.caption(":material/info: advisory 없음", width="content")
        st.caption(f":material/verified: {latest_text}", help=latest_help or None, width="content")
    for s in e.exclusions:
        _exclusion(s)
    note = data.bulletin_note(e)
    cells = [
        ("컴포넌트", e.component, None),
        ("취약 메서드", "  \n".join(e.changed_methods), None),
        ("유형", e.pattern_type, None),
        ("영향 버전", ", ".join(e.affected_versions), None),
        ("검사 분류", e.guard_type, None),
        ("공지", e.bulletin, note),
        ("취약점 종류", e.advisory_type, None),
        ("심각도", e.severity, None),
    ]
    heights = ROW_HEIGHTS_WITH_EXCLUSION if e.exclusions else ROW_HEIGHTS
    for row, height in zip((cells[:4], cells[4:]), heights):
        with st.container(horizontal=True, gap="small"):
            for label, value, help in row:
                _cell(label, value, help, height)


DIFF_HEIGHT = ui.vh(248)   # diff 코드 칸 높이. 넘치면 이 칸 안에서만 스크롤


def _diff(e: data.CveEntry) -> None:
    """sources/<CVE>/patch.diff 원문 그대로 (내용 수정·발췌 없음). 없으면 '원래 패치' 제목 없이 커밋 해시 + 안내."""
    diff = ui.patch_diff(e.cve_id)
    if diff is not None:
        src = ui.source(e.cve_id)
        st.markdown(f"**{data.patch_title(e, src.meta if src else None)}**")
    if e.commit:
        st.caption(f"커밋 {e.commit}" + (f" · 부모 커밋 {e.parent_commit}" if e.parent_commit else ""))
    if diff is None:
        st.caption(f":material/info: diff 는 sources/{e.cve_id}/patch.diff 가 있는 CVE 만 제공")
        return
    if e.changed_files:
        # 파일 이름만 한 줄로 (경로가 길면 줄이 접혀 탭이 넘침), 전체 경로는 ⓘ
        st.caption("바뀐 파일 " + " · ".join(Path(f).name for f in e.changed_files),
                   help="\n".join(f"- `{f}`" for f in e.changed_files))
    st.code(diff, language="diff", height=DIFF_HEIGHT)


# --------------------------------------------------------------------------- 탭 + 회고 평가 요약
left, right = st.columns([2, 1], gap="small")

with left:
    info_tab, diff_tab = st.tabs(["패치 정보", "diff"], height=TAB_HEIGHT)
    with info_tab:
        if entry is None:
            ui.empty_state("CVE 목록 없음")
        else:
            _patch_info(entry)
    with diff_tab:
        if entry is None:
            ui.empty_state("CVE 목록 없음")
        else:
            _diff(entry)

with right:
    with ui.card(
        "회고 평가 요약",
        subtitle="과거 스냅샷 후보가 이후 공지 패치와 일치하는지 (M11)",
        height=TAB_HEIGHT + 46,
        key="retro_summary",
    ):
        retro = ui.retro()   # #81 evaluation/retro/result.json (집계만)
        if retro is None:
            ui.empty_state(data.RETRO_NONE)
        else:
            s = retro.get("summary") or {}
            path, pr = data.RESULT_SOURCES["retro"]
            st.caption(f"일치 method {s.get('method_matches', '–')} · file {s.get('file_matches', '–')} "
                       f"(규칙 {len(s.get('rules') or [])}개 전체)", help=f"출처: `{path}` ({pr})")
            rows = data.retro_match_rows(retro, entry.cve_id if entry else None)
            if rows:
                st.dataframe(pd.DataFrame(rows), hide_index=True, height="auto")
            else:
                st.caption(f"{entry.cve_id if entry else '–'} 규칙의 일치 없음")
