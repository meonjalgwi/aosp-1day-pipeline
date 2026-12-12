"""보고서 — 평가 결과(전체 CVE) · 보고서 미리보기 · 다운로드 (D-9).

#54 합의: 상단 메뉴 5페이지, 각 페이지 안 요소는 탭으로. eval.json 상세 결과는 보고서 화면 (본문 4번·정리표).
- 평가 결과 탭: 전체 CVE 기준 (상단 CVE 선택과 무관). evaluation/evaluation.json(scripts/evaluate_candidates.py)을
  먼저, 없으면 eval.json(Evaluation 에 있는 키만), 둘 다 없으면 '평가 전' + 범위 밖 사유 표.
  #54 에서 숫자 카드는 선택한 CVE 기준, 전체 요약은 보고서로 정함 → 안쪽 탭 9개(규칙 유효성·유사 결함 탐지·
  회고 검증(#81)·도달성(#65)·grep 비교(#71)·라벨 일치도(#83) 등)와 오른쪽 제외·보류 사유 표.
  Vanir 비교는 미실시 (docs/limitations.md L7).
- 보고서 미리보기 탭: 선택한 CVE 의 report.md 가 있으면 그것, 없으면 M9 공개용 보고서(report/report_public.md, CVE 전체).
- 다운로드 탭: 선택한 CVE 의 report.* 가 있으면 그것, 없으면 공개용 report_public.md·json (summary.public 이 true 일 때만).
- 남은 일: 한/영 보고서 전환 (D-9) — M9 공개용 보고서는 한국어 하나.
"""

from __future__ import annotations

import pandas as pd
import streamlit as st

from aosp1day.dashboard import data, ui

# 높이 px 는 1440×900 기준. 발표 노트북(1440×765)까지는 그대로, 900 보다 큰 창에서는 ui.vh 가 늘린다.
TAB_HEIGHT = ui.vh(540)   # 위에 스캔 기준 줄이 있어 560 → 540
PREVIEW_HEIGHT = ui.vh(450)   # report.md 미리보기 칸. 넘치면 칸 안에서만 스크롤
EVAL_PENDING = "평가 전 (M11)"
REPORT_PENDING = "보고서 생성 전 (M9)"

entry = ui.current_cve()


EVAL_INNER_HEIGHT = ui.vh(370)   # evaluation.json 세부 탭 높이. 넘치면 이 탭 안에서만 스크롤
REASON_TABLE_MAX = ui.vh(213, 0.7)   # 사유 표 최대 높이 (5줄). 넘치면 표 안에서만 스크롤
PER_CVE_HEIGHT = ui.vh(260)      # eval.json per_cve 표 (evaluation.json 이 없을 때만)


def _evaluation(ev: dict) -> None:
    """scripts/evaluate_candidates.py 의 evaluation.json. 값은 파일 그대로 (비율만 % 표기)."""
    rv = ev.get("rule_validity") or {}
    ab = (ev.get("accuracy") or {}).get("track_A_B") or {}
    rev = str(ev.get("aosp_revision", "") or "")
    st.markdown("**평가 (evaluation.json)**",
                help=f"scripts/evaluate_candidates.py 결과 · aosp_revision {rev[:8] or '–'} · "
                     f"revision_matches {ev.get('revision_matches', '–')} · 미검토 후보 {len(ev.get('unlabeled') or [])}건")
    kappa = ev.get("kappa")
    labelers = ev.get("labelers") or {}
    st.caption(f"주 지표 Track A+B · Precision {data.pct(ab.get('precision'))} · 오탐률 {data.pct(ab.get('fp_rate'))} "
               f"· 후보 {ab.get('candidates', '–')} (tp {ab.get('tp', '–')} · fp {ab.get('fp', '–')} · "
               f"hold {ab.get('hold', '–')}) · κ{_kappa_text(kappa)}",
               help="κ: 라벨러 두 명의 일치도. " + " · ".join(f"라벨러 {k}: {v}" for k, v in labelers.items()))
    # 첫 탭: 최신 Android 패치 반영 (예전에는 평가 아래 따로 있던 표. 탭 안 스크롤을 없애려고 옮김)
    target = ui.scan_target()
    latest_label = f"{target.name if target else '최신 Android'} 반영"
    latest_tab, rule_tab, scan_tab, acc_tab, fp_tab, retro_tab, reach_tab, grep_tab, agree_tab = st.tabs(
        [latest_label, "규칙 유효성", "유사 결함 탐지", "후보 정확성", "fp 사유", "회고 검증", "도달성", "grep 비교",
         "라벨 일치도"],
        height=EVAL_INNER_HEIGHT)
    with latest_tab:
        _latest_section(compact=True)
    with rule_tab:
        status = rv.get("inventory_status") or {}
        rows = [
            {"항목": "스캔한 규칙 (차분 검증 PASS)", "값": f"{rv.get('rules_pass', '–')} / {rv.get('rules_scanned', '–')}"},
            {"항목": "인벤토리 CVE", "값": f"{rv.get('inventory_total', '–')}건 ("
                                         + ", ".join(f"{k} {v}" for k, v in status.items()) + ")"},
            {"항목": "규칙 채택률 (PASS / READY)", "값": data.pct(rv.get("adoption_rate_ready"))},
            {"항목": "규칙 채택률 (PASS / HISTORICAL 제외 전체)",
             "값": f"{data.pct(rv.get('adoption_rate_target'))} (대상 {rv.get('target_non_historical', '–')})"},
        ]
        st.dataframe(pd.DataFrame(rows), hide_index=True, height="auto")
    with scan_tab:
        st.dataframe(pd.DataFrame(data.scan_rows(ev)), hide_index=True, height="auto", placeholder="–")
    with acc_tab:
        st.dataframe(pd.DataFrame(data.accuracy_rows(ev)), hide_index=True, height="auto", placeholder="–")
    with fp_tab:
        st.dataframe(pd.DataFrame(data.fp_reason_rows(ev)), hide_index=True, height="auto", placeholder="–")
    with retro_tab:
        _retro_tab()
    with reach_tab:
        _reach_tab()
    with grep_tab:
        _baseline_tab()
    with agree_tab:
        _label_agreement_tab()


def _kappa_text(kappa) -> str:
    """주 지표 줄의 κ: evaluation.json 값 → #83 result.json 의 3분류 κ → README 만 있으면 탭 안내 → '– (#83)'."""
    if kappa is not None:
        return f" {kappa}"
    k83 = data.label_agreement_kappa(ui.label_agreement_result())
    if k83 is not None:
        return f" {k83} (#83)"
    return ": 라벨 일치도 탭 (#83)" if ui.label_agreement() is not None else " – (#83)"


def _label_agreement_tab() -> None:
    """#83 문서를 그대로 markdown 으로 (숫자를 따로 뽑아 표로 만들지 않음). 넘치면 이 탭 안에서만 스크롤."""
    result = ui.label_agreement_result()
    doc = ui.label_agreement()
    if result is None and doc is None:
        ui.empty_state(data.LABEL_AGREEMENT_NONE)
        return
    if result is not None:   # 숫자는 result.json 에서
        snap = result.get("snapshot") or {}
        st.caption(f":material/description: {data.LABEL_AGREEMENT_RESULT.as_posix()} · #83",
                   help=data.LABEL_AGREEMENT_HELP + "\n- snapshot: " + " · ".join(f"{k} {v}" for k, v in snap.items()))
        _revision_check(data.label_agreement_revision(result), "라벨 일치도 결과")
        _table(data.label_agreement_rows(result))
        st.caption("counts")
        _table(data.label_count_rows(result))
    if doc is not None:
        if result is None:
            st.caption(f":material/description: {data.LABEL_AGREEMENT_FILE.as_posix()} · #83", help=data.LABEL_AGREEMENT_HELP)
            st.markdown(doc)
        else:
            with st.expander(f"문서 보기 ({data.LABEL_AGREEMENT_FILE.as_posix()})"):
                st.markdown(doc)


def _source_line(name: str, extra: str = "", help_extra: str = "") -> None:
    """탭 첫 줄: 출처 파일 · PR (ⓘ). extra 는 같은 줄에 붙는 짧은 값."""
    path, pr = data.RESULT_SOURCES[name]
    st.caption(f":material/description: {path} · {pr}" + (f" · {extra}" if extra else ""),
               help=f"출처: `{path}` ({pr}). 집계만 커밋, 후보별 결과(rows.json)는 L5 로 커밋하지 않음."
                    + (f"\n\n{help_extra}" if help_extra else ""))


def _revision_check(revision: str, what: str) -> None:
    warning = data.revision_warning(revision, ui.scan_target(), what)
    if warning:
        st.caption(f":orange[:material/warning: {warning}]")


def _table(rows: list[dict]) -> None:
    if rows:
        st.dataframe(pd.DataFrame(rows), hide_index=True, height="auto", placeholder="–")
    else:
        st.caption("–")


def _retro_tab() -> None:
    retro = ui.retro()
    if retro is None:
        ui.empty_state(data.RETRO_NONE)
        return
    _source_line("retro")
    _table(data.retro_summary_rows(retro))
    st.caption("일치 (matches)")
    _table(data.retro_match_rows(retro))


def _reach_tab() -> None:
    reach = ui.reach_summary()
    if reach is None:
        ui.empty_state(data.REACH_NONE)
        return
    s = reach.get("summary") or {}
    _source_line("reach", help_extra=f"code: {s['code']}" if s.get("code") else "")
    _revision_check(str(s.get("aosp_revision", "") or ""), "도달성 결과")
    _table(data.reach_summary_rows(reach))


def _baseline_tab() -> None:
    baseline = ui.baseline()
    if baseline is None:
        ui.empty_state(data.BASELINE_NONE)
        return
    s = baseline.get("summary") or {}
    metric_rows, notes = data.baseline_metric_rows(baseline)
    _source_line("baseline", help_extra=notes)
    _revision_check(str(s.get("aosp_revision", "") or ""), "grep 비교 결과")
    _table(data.baseline_summary_rows(baseline))
    st.caption("metrics (grep · scan · reach)", help=notes or None)
    _table(metric_rows)
    st.caption("규칙별 (rules)")
    _table(data.baseline_rule_rows(baseline))


def _eval_section() -> bool:
    """평가 구역. evaluation.json 이 있으면 Android 17 표도 그 안쪽 탭에 그렸으므로 True."""
    evaluation = ui.evaluation()   # evaluation/evaluation.json 을 먼저
    if evaluation is not None:
        _evaluation(evaluation)
        return True
    st.markdown("**평가 (eval.json)**")
    ev = ui.eval_result()
    if ev is None:
        ui.empty_state(EVAL_PENDING, "eval.json 이 아직 생성되지 않았습니다.")
        return
    with st.container(horizontal=True, gap="small"):
        for key in data.EVAL_METRICS:
            value = ev.get(key)
            with st.container(border=True):
                st.caption(key)
                st.markdown("–" if value is None else str(value))
    per_cve = [c for c in ev.get("per_cve", []) or [] if isinstance(c, dict)]
    st.caption(f"per_cve {len(per_cve)}건")
    if per_cve:
        rows = [{k: c.get(k) for k in data.EVAL_PER_CVE} for c in per_cve]
        st.dataframe(pd.DataFrame(rows, columns=list(data.EVAL_PER_CVE)), hide_index=True, height=PER_CVE_HEIGHT,
                     placeholder="–")


def _latest_section(compact: bool = False) -> None:
    """대표 CVE 의 최신 Android 패치 반영 (latest_check.json). 미반영 의심은 확인 위치를 비움 (L5).
    compact: 평가 안쪽 탭 안에 그릴 때 제목을 작은 글씨로."""
    checks = ui.latest_checks()
    target = ui.scan_target()
    name = target.name if target else "최신 Android"
    title = f"{name} 패치 반영 (대표 {len(checks)}건)"
    if compact:
        st.caption(title, help=data.LATEST_METHOD_HELP)
    else:
        st.markdown(f"**{title}**", help=data.LATEST_METHOD_HELP)
    if not checks:
        st.caption("latest_check.json 없음 (scripts/check_latest_patch.py 실행 전)")
        return
    rows = [{"CVE": cve, "판정": c.get("verdict", "–"), "확인 위치": data.checked_in_text(c),
             "원래 위치 재탐지": c.get("rule_hits_at_original")} for cve, c in checks.items()]
    st.dataframe(pd.DataFrame(rows), hide_index=True, height="auto", placeholder="–")


def _reason_table(items: list[data.ReasonCount], with_notes: bool) -> None:
    # 숫자 열을 사유 바로 뒤에: 설명·메모가 길어 표가 가로로 스크롤돼도 기록 수는 늘 보이게
    rows = [{"사유": r.code, "기록 수": r.count, "설명": r.text, **({"메모": " / ".join(r.notes)} if with_notes else {})}
            for r in items]
    if not rows:
        st.caption("없음")
        return
    auto = 35 * (len(rows) + 1) + 3   # st.dataframe 의 "auto" 높이 (줄 35px + 머리 줄)
    st.dataframe(pd.DataFrame(rows), hide_index=True, height=auto if auto <= REASON_TABLE_MAX else REASON_TABLE_MAX)


def _scope_section() -> None:
    reasons = ui.scope_reasons()
    st.markdown("**제외 사유** :gray[· excluded_cases.json 기록 수]",
                help="dataset/type_coverage.md 와 같은 방식. 두 표를 더한 합계는 내지 않습니다.")
    _reason_table(reasons.excluded, with_notes=True)
    st.markdown("**보류 사유** :gray[· cve_inventory.json hold_reasons 기록 수]")
    if reasons.hold is None:
        st.caption(f":material/info: {data.HOLD_PENDING_TEXT}")
    else:
        _reason_table(reasons.hold, with_notes=False)


def _eval_tab() -> None:
    st.caption(":material/public: 전체 CVE 기준 (상단 CVE 선택과 무관)")
    left, right = st.columns([1, 1], gap="medium")
    with left:
        if not _eval_section():   # evaluation.json 이 없을 때만 예전 자리(평가 아래)에
            _latest_section()
    with right:
        _scope_section()


def _public_caption(rep: data.PublicReport) -> str:
    count = f"대표 {rep.cve_count}건 전체" if rep.cve_count else "CVE 전체"
    return f":material/public: M9 공개용 보고서 · {count} · {rep.md_name} (선택한 CVE 와 무관)"


def _preview_tab() -> None:
    md = ui.optional(entry.cve_id, "report.md") if entry else None
    if md is not None:   # CVE 별 report.md 가 있으면 그것을 먼저
        st.caption(f"{entry.cve_id} · report.md")
        with st.container(height=PREVIEW_HEIGHT, border=True):
            st.markdown(md)
        return
    rep = ui.public_report()
    if rep.status == "not_public":
        ui.empty_state(data.PUBLIC_REPORT_NOT_PUBLIC, f"report/{rep.json_name} 의 summary.public 이 true 가 아님")
        return
    if rep.status != "ok":
        ui.empty_state(REPORT_PENDING, "report.md 가 아직 생성되지 않았습니다.")
        return
    st.caption(_public_caption(rep))
    with st.container(height=PREVIEW_HEIGHT, border=True):
        st.markdown(rep.markdown)


def _download_tab() -> None:
    files = ui.report_files(entry.cve_id) if entry else []
    if not files:
        rep = ui.public_report()
        if rep.status == "not_public":
            ui.empty_state(data.PUBLIC_REPORT_NOT_PUBLIC, f"report/{rep.json_name} 의 summary.public 이 true 가 아님")
            return
        if rep.status != "ok":
            ui.empty_state(REPORT_PENDING, "내려받을 report.* 파일이 없습니다.")
            return
        st.caption(_public_caption(rep))
        with st.container(horizontal=True, gap="small"):
            for name, content in rep.files:
                st.download_button(name, content, file_name=name, mime=data.REPORT_MIME.get(name),
                                   icon=":material/download:", key=f"dl_public_{name}")
        return
    st.caption(f"{entry.cve_id} · 있는 파일만 표시")
    with st.container(horizontal=True, gap="small"):
        for name, content in files:
            st.download_button(name, content, file_name=f"{entry.cve_id}-{name}", mime=data.REPORT_MIME.get(name),
                               icon=":material/download:", key=f"dl_report_{name}")


ui.scan_basis_line(None)
eval_tab, preview_tab, download_tab = st.tabs(["평가 결과", "보고서 미리보기", "다운로드"], height=TAB_HEIGHT)
with eval_tab:
    _eval_tab()
with preview_tab:
    _preview_tab()
with download_tab:
    _download_tab()
