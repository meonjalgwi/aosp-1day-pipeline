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
CVE_CHANGED_KEY = "cve_changed_note"   # 상태 버튼이 CVE 를 바꿨을 때 한 번 보여 줄 문구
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
def candidates_source(cve_id: str) -> str | None:
    return data.candidates_source(cve_id)


@st.cache_data(show_spinner=False)
def label_criteria() -> str | None:
    return data.label_criteria()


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
    """팝오버에서 CVE 를 고르면 선택을 바꾸고, 상태 버튼을 그 CVE 의 상태로 맞춘다 (상태가 둘이면 '전체')."""
    picked = st.session_state.get(widget_key)
    if picked:
        st.session_state[CVE_KEY] = picked
        st.session_state[STATUS_FILTER_KEY] = status_for(picked)
        st.session_state.pop(CVE_CHANGED_KEY, None)


def status_for(cve_id: str) -> str:
    """CVE 하나에 맞는 상태 버튼: 상태가 하나면 그 상태, 둘 이상(48549 등)이거나 목록에 없으면 '전체'."""
    entry = entries_by_id().get(cve_id)
    values = list(dict.fromkeys(entry.status_values)) if entry else []
    return values[0] if len(values) == 1 else ALL


def _on_status() -> None:
    """상태 버튼을 누르면: 선택한 CVE 가 그 상태가 아니면 그 상태의 첫 CVE 로 바꾸고 문구를 남긴다.
    '전체'(또는 버튼을 다시 눌러 해제)는 CVE 를 바꾸지 않는다."""
    status = st.session_state.get(STATUS_FILTER_KEY) or ALL
    st.session_state.pop(CVE_CHANGED_KEY, None)
    if status == ALL:
        return
    entry = current_cve()
    if entry is not None and status in entry.status_values:
        return
    first = next((e for e in cve_list() if status in e.status_values), None)
    if first is None:
        return
    st.session_state[CVE_KEY] = first.cve_id
    st.session_state[CVE_CHANGED_KEY] = (f"{first.cve_id} 로 바뀜", f"{status} 버튼: 고른 CVE 가 {status} 가 아니어서 {status} 의 첫 CVE 로")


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


# --------------------------------------------------------------------------- 화면 높이 (발표 노트북)
# 칸·탭 높이(px)는 1440×900 기준으로 잡고, 900 보다 큰 창에서는 늘린다 (#93).
# 발표 노트북은 1440×765 (devicePixelRatio 2). 아래 여백을 줄여(config.toml paddingBottom) 765 에서도 900 과 같은 높이.
# Streamlit 은 창 크기를 알려 주지 않아서
# 작은 JS 부품(st.components.v2)이 window.innerHeight 를 보내고, 값이 오기 전에는 가장 작은 765 로 그린다
# (페이지가 넘치지 않게). 색·구성은 바꾸지 않는다.

VIEWPORT_KEY = "viewport_h"   # 테스트는 이 값을 직접 넣어 765·900 을 확인 (AppTest 에서는 JS 가 돌지 않음)
VIEWPORT_DESIGN = 900         # 페이지들의 px 높이를 잡은 기준
VIEWPORT_MIN = 765            # 발표 노트북. 이보다 작은 창은 765 로 보고 그림 (페이지 스크롤이 생길 수 있음)
VIEWPORT_MAX = 1200
MIN_BOX = 60                  # 칸 하나의 최소 높이
# 페이지 아래 여백: Streamlit 기본 140px 를 .streamlit/config.toml paddingBottom 5px 로 줄여 되찾은 높이.
# 1440×900 에서 잡은 칸 높이는 창이 765 까지 작아져도 그대로 둔다 (765 보다 작은 창은 765 로 보고 그림).
PADDING_DEFAULT = 140
PADDING_BOTTOM = 5            # config.toml [theme] paddingBottom 과 같은 값 (테스트로 확인)
PADDING_RECLAIMED = PADDING_DEFAULT - PADDING_BOTTOM   # 135 = 900 - 765

_VIEWPORT_JS = """
export default function(component) {
  const { setStateValue } = component;
  const send = () => setStateValue("h", window.innerHeight);
  send();
  let timer;
  window.addEventListener("resize", () => { clearTimeout(timer); timer = setTimeout(send, 200); });
}
"""
_viewport_probe = st.components.v2.component("aosp1day_viewport_probe", js=_VIEWPORT_JS)


def viewport_probe() -> None:
    """창 높이를 받아 session_state[VIEWPORT_KEY] 에 둔다. 머리 줄(가로)에 1px 로 넣어 높이를 차지하지 않음."""
    result = _viewport_probe(key="viewport_probe", on_h_change=lambda: None, width=1)
    h = getattr(result, "h", None) if result is not None else None
    if isinstance(h, (int, float)) and h > 0:
        st.session_state[VIEWPORT_KEY] = int(h)


def viewport_height() -> int:
    h = st.session_state.get(VIEWPORT_KEY) or VIEWPORT_MIN
    return max(VIEWPORT_MIN, min(VIEWPORT_MAX, int(h)))


def vh(px: int, share: float = 1.0) -> int:
    """1440×900 기준 높이 px 를 지금 창 높이에 맞춤: 900 과의 차이 중 share 만큼을 이 칸이 나눠 가진다.

    창이 900 보다 작으면 줄인 아래 여백(PADDING_RECLAIMED)만큼은 줄이지 않는다 → 765~900 에서는 900 과 같은 높이.
    900 보다 크면 늘어난 만큼 키운다. 한 화면에 세로로 쌓인 칸들의 share 합은 1 이하로 둔다
    (예: 탭 1.0, 탭 안 표 0.5 · 상세 0.5).
    """
    diff = viewport_height() - VIEWPORT_DESIGN
    if diff < 0:
        diff = min(0, diff + PADDING_RECLAIMED)
    return max(MIN_BOX, round(px + share * diff))


# --------------------------------------------------------------------------- 페이지 머리 · 필터 줄


def page_header(title: str, icon: str) -> None:
    """한 줄 머리: 아이콘 + 굵은 제목 + 회색 요약 / 오른쪽 작은 보조 버튼."""
    entry = current_cve()
    with st.container(horizontal=True, vertical_alignment="bottom", gap="small"):
        st.markdown(f"## {icon} {title}", width="content")
        st.caption(_summary(entry), width="stretch")
        viewport_probe()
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
    """상태 세그먼트 + CVE 선택 팝오버. 충돌 CVE 면 오른쪽에 경고.

    상태 버튼과 선택한 CVE 를 맞춘다 (#93 B안): 버튼을 누르면 그 상태가 아닌 CVE 는 그 상태의 첫 CVE 로 바뀌고
    ("CVE-… 로 바뀜" 한 줄), 팝오버에서 CVE 를 고르면 버튼이 그 CVE 의 상태로 바뀐다 (상태가 둘이면 '전체').
    """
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
            on_change=_on_status,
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
        note = st.session_state.pop(CVE_CHANGED_KEY, None)   # 한 번만 (다음 동작 때 사라짐)
        if note:   # 같은 줄에 짧게 (상태 충돌 안내와 함께여도 한 줄), 이유는 ⓘ
            st.caption(f":material/swap_horiz: {note[0]}", help=note[1], width="content")
        if entry is not None and entry.conflict:
            # 같은 줄에 둬서 CVE 에 따라 페이지 높이가 달라지지 않게 함
            conflict_note(entry)
        elif not note:   # 바뀜 문구가 있으면 출처 문구는 생략 (한 줄 안에 두려고)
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


# --------------------------------------------------------------------------- 표 (가로 넘침 방지)

TABLE_EDGE = 12   # st.dataframe 오른쪽 아래 크기 조절 손잡이가 표 밖으로 10px 나가므로 그만큼 비워 둠


def table(df, **kwargs):
    """칸 폭을 꽉 채우는 st.dataframe 대신. 오른쪽에 TABLE_EDGE px 를 비워, 크기 조절 손잡이(right:-10px)가
    고정 높이 탭(overflow auto)에 가로 스크롤을 만들지 않게 한다 (#93: 보고서 > 평가 결과·변종 후보에서 화면이 옆으로 밀림).
    대시보드의 표는 모두 이 함수로 그린다.
    긴 칸(메모 등)은 표 안에서만 가로 스크롤."""
    with st.container(horizontal=True, gap=None):
        result = st.dataframe(df, width="stretch", **kwargs)
        st.space(TABLE_EDGE)
    return result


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
