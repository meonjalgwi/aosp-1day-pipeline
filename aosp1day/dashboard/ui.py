"""M10 대시보드 공통 화면 조각.

페이지 머리 · 필터 줄(상태 세그먼트 + CVE 선택 팝오버) · 구역 머리 · 카드 · 빈 상태 · 상태 배지.
파일 읽기는 하지 않고 data.py 를 st.cache_data 로 감싸서 쓴다.
"""

from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Iterator

import streamlit as st

from aosp1day.dashboard import data

DEFAULT_CVE = "CVE-2023-40105"          # final-demo §1 GUARD_ADDITION 대표 (1주차 필수 E2E)
CVE_KEY = "cve_id"
STATUS_FILTER_KEY = "status_filter"
ALL = "전체"

# 상태 배지: 색 + 아이콘 + 글자 (색만으로 구분하지 않음)
STATUS_STYLE: dict[str, tuple[str, str]] = {
    "READY": ("green", ":material/check_circle:"),
    "NEEDS_WORK": ("orange", ":material/construction:"),
    "HISTORICAL": ("gray", ":material/history:"),
    "EXCLUDED": ("red", ":material/block:"),
}
VERDICT_STYLE: dict[str, tuple[str, str]] = {
    "PASS": ("green", ":material/check_circle:"),
    "WARN": ("orange", ":material/warning:"),
    "FAIL": ("red", ":material/cancel:"),
}


# --------------------------------------------------------------------------- 캐시된 로더


@st.cache_data(show_spinner=False)
def cve_list() -> list[data.CveEntry]:
    return data.load_cve_list()


@st.cache_data(show_spinner=False)
def pattern(cve_id: str) -> dict | None:
    return data.load_pattern(cve_id)


@st.cache_data(show_spinner=False)
def rule_result(cve_id: str) -> data.RuleResult | None:
    return data.load_rule_result(cve_id)


@st.cache_data(show_spinner=False)
def baseline_match() -> data.BaselineMatch | None:
    return data.baseline_match()


@st.cache_data(show_spinner=False)
def source(cve_id: str) -> data.SourceInfo | None:
    return data.load_source(cve_id)


@st.cache_data(show_spinner=False)
def patch_diff(cve_id: str) -> str | None:
    return data.load_patch_diff(cve_id)


@st.cache_data(show_spinner=False)
def candidates(cve_id: str) -> list[dict] | None:
    return data.load_candidates(cve_id)


@st.cache_data(show_spinner=False)
@st.cache_data(show_spinner=False)
def labels() -> dict | None:
    return data.load_labels()


@st.cache_data(show_spinner=False)
def optional(cve_id: str, name: str):
    return data.load_optional(cve_id, name)


@st.cache_data(show_spinner=False)
def eval_result() -> dict | None:
    return data.load_eval()


@st.cache_data(show_spinner=False)
def label_agreement_result() -> dict | None:
    return data.load_label_agreement_result()


@st.cache_data(show_spinner=False)
def label_agreement() -> str | None:
    return data.load_label_agreement()


@st.cache_data(show_spinner=False)
def retro() -> dict | None:
    return data.load_retro()


@st.cache_data(show_spinner=False)
def reach_summary() -> dict | None:
    return data.load_reach_summary()


@st.cache_data(show_spinner=False)
def baseline() -> dict | None:
    return data.load_baseline()


@st.cache_data(show_spinner=False)
def public_report() -> data.PublicReport:
    return data.load_public_report()


@st.cache_data(show_spinner=False)
def evaluation() -> dict | None:
    return data.load_evaluation()


@st.cache_data(show_spinner=False)
def scope_reasons() -> data.ScopeReasons:
    return data.scope_reasons()


@st.cache_data(show_spinner=False)
def report_files(cve_id: str) -> list[tuple[str, bytes]]:
    return data.report_files(cve_id)


@st.cache_data(show_spinner=False)
def latest_check(cve_id: str) -> dict | None:
    return data.load_latest_check(cve_id)


@st.cache_data(show_spinner=False)
def latest_checks() -> dict[str, dict]:
    return data.load_latest_checks()


@st.cache_data(show_spinner=False)
def scan_target() -> data.ScanTarget | None:
    return data.load_scan_target()


@st.cache_data(show_spinner=False)
def scan_basis(cve_id: str | None) -> data.ScanBasis:
    return data.scan_basis(cve_id)


def scan_basis_line(cve_id: str | None) -> None:
    """변종 후보·보고서 페이지 위: '스캔 기준: …' 한 줄 + (값이 서로 다르면) 경고 한 줄씩."""
    basis = scan_basis(cve_id)
    with st.container(horizontal=True, gap="medium"):
        st.caption(f":material/deployed_code: {basis.text}", width="content",
                   help="revision 은 candidates.json 의 aosp_revision, 브랜치는 dataset/aosp_target.md")
        # 공개 기준 (Step 8): 전환 버튼 없이 항상 적용
        st.caption(f":material/lock: {data.MASK_NOTICE}", help=data.MASK_HELP, width="content")
    for w in basis.warnings:
        st.caption(f":orange[:material/warning: {w}]")


def processing(cve_id: str) -> data.Processing | None:
    """처리 상태와 이유 (data.processing_status). CVE 목록에 없으면 None."""
    entry = entries_by_id().get(cve_id)
    return _processing(entry) if entry else None


@st.cache_data(show_spinner=False)
def _processing(entry: data.CveEntry) -> data.Processing:
    return data.processing_status(entry)


def missing_note(what: str, cve_id: str | None) -> None:
    """'결과 없음' 안내: '<what> 없음 — <처리 상태와 이유>' 한 줄."""
    p = processing(cve_id) if cve_id else None
    st.caption(f":material/info: {what} 없음 — {p.text if p else '–'}")


# --------------------------------------------------------------------------- 선택된 CVE


def entries_by_id() -> dict[str, data.CveEntry]:
    return {e.cve_id: e for e in cve_list()}


def current_cve() -> data.CveEntry | None:
    entries = entries_by_id()
    if not entries:
        return None
    cve_id = st.session_state.get(CVE_KEY)
    if cve_id not in entries:
        cve_id = DEFAULT_CVE if DEFAULT_CVE in entries else next(iter(entries))
        st.session_state[CVE_KEY] = cve_id
    return entries[cve_id]


def _on_pick(widget_key: str) -> None:
    picked = st.session_state.get(widget_key)
    if picked:
        st.session_state[CVE_KEY] = picked


# --------------------------------------------------------------------------- 배지


def status_badge(status: str) -> None:
    color, icon = STATUS_STYLE.get(status, ("gray", ":material/help:"))
    st.badge(status, icon=icon, color=color)


def verdict_badge(verdict: str) -> None:
    color, icon = VERDICT_STYLE.get(verdict, ("gray", ":material/help:"))
    st.badge(verdict or "판정 없음", icon=icon, color=color)


def status_text(status: str) -> str:
    """markdown 안에 넣는 상태 배지 문자열."""
    color, icon = STATUS_STYLE.get(status, ("gray", ":material/help:"))
    return f":{color}-badge[{icon} {status}]"


def verdict_text(verdict: str) -> str:
    """markdown 안에 넣는 판정 배지 문자열."""
    color, icon = VERDICT_STYLE.get(verdict, ("gray", ":material/help:"))
    return f":{color}-badge[{icon} {verdict or '판정 없음'}]"


# --------------------------------------------------------------------------- 페이지 머리 · 필터 줄


def page_header(title: str, icon: str) -> None:
    """한 줄 머리: 아이콘 + 굵은 제목 + 회색 요약 / 오른쪽 작은 보조 버튼."""
    entry = current_cve()
    with st.container(horizontal=True, vertical_alignment="bottom", gap="small"):
        st.markdown(f"## {icon} {title}", width="content")
        st.caption(_summary(entry), width="stretch")
        if st.button(
            "다시 읽기",
            icon=":material/refresh:",
            type="tertiary",
            help="파일을 다시 읽습니다 (캐시 비우기)",
            key="reload",
        ):
            st.cache_data.clear()
            st.rerun()


def _summary(entry: data.CveEntry | None) -> str:
    if entry is None:
        return "CVE 목록 없음"
    parts = [entry.cve_id, entry.status_label]
    if entry.pattern_type:
        parts.append(entry.pattern_type)
    if entry.bulletin:
        parts.append(f"공지 {entry.bulletin}")
    return " · ".join(parts)


def filter_row() -> None:
    """상태 세그먼트 + CVE 선택 팝오버. 충돌 CVE 면 오른쪽에 경고."""
    entries = cve_list()
    entry = current_cve()
    counts = data.status_counts(entries)
    options = [ALL, *data.STATUS_ORDER]

    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        status = st.segmented_control(
            "상태",
            options,
            default=ALL,
            key=STATUS_FILTER_KEY,
            label_visibility="collapsed",
            format_func=lambda s: f"{s} {len(entries)}" if s == ALL else f"{s} {counts.get(s, 0)}",
            width="content",
        ) or ALL
        shown = [e for e in entries if status == ALL or status in e.status_values]

        label = f"{entry.cve_id} · {entry.status_label}" if entry else "CVE 선택"
        with st.popover(label, icon=":material/tune:", width="content"):
            st.caption(f"CVE {len(shown)}개" + ("" if status == ALL else f" · {status}"))
            ids = [e.cve_id for e in shown]
            key = f"cve_pick_{status}"
            with st.container(height=360, border=False):
                st.radio(
                    "CVE",
                    ids,
                    index=ids.index(entry.cve_id) if entry and entry.cve_id in ids else None,
                    key=key,
                    on_change=_on_pick,
                    args=(key,),
                    label_visibility="collapsed",
                    format_func=lambda cid: _pick_label(cid),
                    captions=[_pick_caption(e) for e in shown],
                )
        st.space("stretch")
        if entry is not None and entry.conflict:
            # 같은 줄에 둬서 CVE 에 따라 페이지 높이가 달라지지 않게 함
            conflict_note(entry)
        else:
            st.caption(
                f"CVE {len(entries)}개 · 출처 dataset/cve_inventory.json + excluded_cases.json",
                width="content",
            )


def _pick_label(cve_id: str) -> str:
    e = entries_by_id()[cve_id]
    mark = " :orange[:material/warning:]" if e.conflict else ""
    return f"**{cve_id}** {' '.join(status_text(s) for s in dict.fromkeys(e.status_values))}{mark}"


def _pick_caption(e: data.CveEntry) -> str:
    reasons = [
        f"{s.reason} ({s.reason_text})" if s.reason_text else s.reason for s in e.statuses if s.reason
    ]
    head = e.pattern_type or ""
    if reasons:
        head = " · ".join(filter(None, [head, *reasons]))
    return head


def conflict_note(entry: data.CveEntry) -> None:
    """두 파일에 상태가 다르게 적힌 CVE: 하나를 고르지 않고 둘 다 표시."""
    detail = "\n".join(
        f"- **{s.source_file}**: {s.status}"
        + (f" · {s.reason}" if s.reason else "")
        + (f" — {s.scope}" if s.scope else "")
        + (f" — {s.detail}" if s.detail else "")
        for s in entry.statuses
    )
    st.markdown(
        f":orange-badge[:material/warning: 상태 충돌] :gray[두 파일 기록을 모두 표시]",
        help=f"두 파일에 상태가 다르게 적혀 있어 하나를 고르지 않고 둘 다 표시합니다.\n\n{detail}",
        width="content",
    )


# --------------------------------------------------------------------------- 구역 · 카드 · 빈 상태


def section_header(title: str, help: str | None = None, raw: object | None = None, raw_name: str = "") -> None:
    """굵은 소제목 + ⓘ, 오른쪽에 원본 JSON 보기·다운로드."""
    with st.container(horizontal=True, vertical_alignment="center", gap="small"):
        st.markdown(f"#### {title}", help=help, width="content")
        st.space("stretch")
        if raw is not None:
            text = json.dumps(raw, indent=2, ensure_ascii=False)
            with st.popover("원본 JSON", icon=":material/data_object:", type="tertiary", width="content"):
                st.code(text, language="json", height=420)
            st.download_button(
                "다운로드",
                text,
                file_name=raw_name or "data.json",
                mime="application/json",
                icon=":material/download:",
                type="secondary",
                key=f"dl_{raw_name}_{title}",
            )


@contextmanager
def card(
    title: str,
    subtitle: str = "",
    badge: tuple[str, str, str] | None = None,
    menu: str | None = None,
    height: int | str = "content",
    key: str | None = None,
) -> Iterator[None]:
    """테두리 카드: 제목 + 작은 배지 + 회색 부제 + 오른쪽 ⋮ 메뉴.

    badge = (글자, 색, 아이콘), menu = ⋮ 안에 보일 markdown.
    """
    with st.container(border=True, height=height, key=key):
        with st.container(horizontal=True, vertical_alignment="center", gap="small"):
            st.markdown(f"**{title}**", width="content")
            if badge:
                st.badge(badge[0], color=badge[1], icon=badge[2])
            st.space("stretch")
            if menu:
                with st.popover("", icon=":material/more_vert:", type="tertiary", width="content"):
                    st.markdown(menu)
        if subtitle:
            st.caption(subtitle)
        yield


def empty_state(message: str, detail: str = "", icon: str = ":material/hourglass_empty:") -> None:
    """파일이 아직 없을 때: 오류 대신 안내."""
    st.markdown(f":gray[{icon} **{message}**]")
    if detail:
        st.caption(detail)
