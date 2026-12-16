"""M10 웹 대시보드 JSON API — 페이지별 응답을 만든다.

원칙 (Streamlit 판과 같음, modules/m10-dashboard/README.md)
- 파일 읽기는 모두 aosp1day/dashboard/data.py 를 그대로 쓴다. 여기서는 모양만 바꾼다.
- 파일 값만 보여 주고 새 숫자를 계산하지 않는다 (비율은 % 표기만).
- L5: 비공개 후보(tp·hold·라벨 없음·masked)의 위치·코드·근거는 응답에 넣지 않는다.
  후보 표는 data.candidate_row, 후보 상세는 data.candidate_detail 결과만 쓴다 (둘 다 이미 가린 값).
- 로컬 절대 경로는 응답에 넣지 않는다 (data.display_path / mask_abs_paths).
- 문구 번역(EN/KO)은 프론트가 한다. 여기서는 코드값과 파일 원문을 그대로 넘긴다.
"""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any

from aosp1day.dashboard import data

DEFAULT_CVE = "CVE-2023-40105"   # Streamlit 판과 같은 기본 CVE (final-demo §1 GUARD_ADDITION 대표)

# 패턴 역할 카드에 보이는 키 (Streamlit views/patterns.py ROLE_FIELDS 와 같음)
ROLE_FIELDS: dict[str, tuple[str, ...]] = {
    "source": ("file", "method", "params"),
    "guard": ("file", "method", "line", "api", "mode_effect", "snippet", "via_helper"),
    "sink": ("file", "method", "line", "call", "snippet", "reason"),
    "unsafe_api": ("file", "method", "line", "name", "argc", "snippet"),
    "safe_api": ("file", "method", "line", "name", "argc", "snippet"),
    "precondition": ("file", "method", "line", "text", "exit"),
    "target_api": ("file", "method", "line", "call", "snippet", "reason"),
}
CHANGE_COLUMNS = ("id", "file", "class", "signature", "status", "pattern_type", "role", "formatting_only")
HIT_COLUMNS = ("file", "method", "line", "api", "snippet", "reason", "target_id")


class NotFound(Exception):
    pass


# --------------------------------------------------------------------------- 공통


def _entries() -> dict[str, data.CveEntry]:
    return {e.cve_id: e for e in data.load_cve_list()}


def _entry(cve_id: str) -> data.CveEntry:
    e = _entries().get(cve_id)
    if e is None:
        raise NotFound(cve_id)
    return e


def _target() -> dict | None:
    t = data.load_scan_target()
    return {"name": t.name, "branch": t.branch, "commit": t.commit} if t else None


def _processing(e: data.CveEntry) -> dict:
    p = data.processing_status(e)
    short, help_text = p.short_without("EXCLUDED")
    return {
        "representative": p.representative,
        "text": p.text,
        "short": short,
        "help": help_text,
        "reasons": [{"status": r.status, "text": r.text, "short": r.short, "help": r.help} for r in p.reasons],
    }


def _status_entry(s: data.StatusEntry) -> dict:
    return {"source_file": s.source_file, "status": s.status, "reason": s.reason, "reason_text": s.reason_text,
            "detail": s.detail, "scope": s.scope,
            "hold_reasons": [{"code": c, "text": t} for c, t in s.hold_reasons] if s.hold_reasons is not None else None}


def _cve_summary(e: data.CveEntry) -> dict:
    reasons = [{"code": s.reason, "text": s.reason_text} for s in e.statuses if s.reason]
    for s in e.statuses:
        for c, t in s.hold_reasons or []:
            reasons.append({"code": c, "text": t})
    return {
        "id": e.cve_id,
        "statuses": list(dict.fromkeys(e.status_values)),
        "status_label": e.status_label,
        "pattern_type": e.pattern_type,
        "bulletin": e.bulletin,
        "conflict": e.conflict,
        "conflict_detail": [_status_entry(s) for s in e.statuses] if e.conflict else [],
        "reasons": reasons,
    }


# --------------------------------------------------------------------------- /api/meta


def meta() -> dict:
    entries = data.load_cve_list()
    default = DEFAULT_CVE if any(e.cve_id == DEFAULT_CVE for e in entries) else (entries[0].cve_id if entries else None)
    return {
        "cves": [_cve_summary(e) for e in entries],
        "status_order": list(data.STATUS_ORDER),
        "status_counts": data.status_counts(entries),
        "total": len(entries),
        "default_cve": default,
        "scan_target": _target(),
        "local_output": data.local_output_enabled(),
    }


# --------------------------------------------------------------------------- /api/cve/<id>/overview


def _latest(cve_id: str) -> dict:
    """Android 17 반영 한 줄 (data.latest_summary 와 같은 판정, 문구 대신 구조로)."""
    check = data.load_latest_check(cve_id)
    target = data.load_scan_target()
    _, help_text = data.latest_summary(check, target)
    if check is None:
        return {"state": "not_checked", "name": target.name if target else None,
                "revision": (target.commit[:8] if target and target.commit else ""), "help": ""}
    verdict = str(check.get("verdict", "") or "")
    rev = str(check.get("aosp_revision", "") or "")[:8]
    if verdict == data.LATEST_SUSPECT:   # L5: 위치·줄·원문 없이
        n_fp = data.suspect_all_fp(cve_id)
        return {"state": "suspect", "name": target.name if target else None, "revision": rev, "verdict": verdict,
                "all_fp": n_fp,
                "help": data.LATEST_METHOD_HELP + ("\n\n" + data.SUSPECT_FP_HELP if n_fp else "")}
    found = data._found_checks(check)
    return {
        "state": "checked",
        "name": target.name if target else None,
        "revision": rev,
        "verdict": verdict,
        "evidence": [f"{PurePosixPath(c.get('file', '')).name}:{c['added_code'].get('line', '–')}" for c in found],
        "delegate": any(c["added_code"].get("checked_in") == "delegate_1hop" for c in found),
        "help": help_text,
    }


def overview(cve_id: str) -> dict:
    e = _entry(cve_id)
    rule = data.load_rule_result(cve_id)
    baseline = data.baseline_match()
    cands = data.load_candidates(cve_id)
    labels_doc = data.load_labels()
    proc = _processing(e)
    kpi: dict[str, Any] = {
        "pattern_type": e.pattern_type or None,
        "rule_status": rule.status if rule and rule.status else None,
        "baseline": {"matched": baseline.matched, "total": baseline.total, "draft": baseline.is_draft,
                     "this_cve": baseline.per_cve.get(cve_id)} if rule and baseline else None,
        "candidates": None, "private": 0, "labeled": None, "label_counts": None,
        "scan_state": "ok" if cands is not None else ("not_scanned" if proc["representative"] else "none"),
    }
    if cands is not None:
        counts = data.label_counts(cands, labels_doc) or {}
        kpi.update(candidates=len(cands), private=sum(data.is_private(c, labels_doc) for c in cands),
                   labeled=sum(n for k, n in counts.items() if k in ("tp", "fp", "hold")),
                   label_counts={k: counts.get(k, 0) for k in ("tp", "fp", "hold")})

    src = data.load_source(cve_id)
    diff = data.load_patch_diff(cve_id)
    committed = str(((src.meta if src else {}) or {}).get("committed_at", "") or "")[:7]

    retro = data.load_retro()
    retro_out = None
    if retro is not None:
        s = retro.get("summary") or {}
        retro_out = {
            "method_matches": s.get("method_matches"), "file_matches": s.get("file_matches"),
            "rules": len(s.get("rules") or []),
            "matches": data.retro_match_rows(retro, cve_id),
            "source": data.RESULT_SOURCES["retro"],
        }

    entries = data.load_cve_list()
    return {
        "cve": _cve_summary(e),
        "kpi": kpi,
        "processing": proc,
        "advisory": bool(e.advisory),
        "latest": _latest(cve_id),
        "exclusions": [_status_entry(s) for s in e.exclusions],
        "info": {
            "component": e.component, "changed_methods": e.changed_methods, "pattern_type": e.pattern_type,
            "affected_versions": e.affected_versions, "guard_type": e.guard_type, "bulletin": e.bulletin,
            "bulletin_note": data.bulletin_note(e), "advisory_type": e.advisory_type, "severity": e.severity,
        },
        "diff": {
            "committed": committed, "affected_versions": e.affected_versions,
            "commit": e.commit, "parent_commit": e.parent_commit,
            "changed_files": e.changed_files, "text": diff,
        },
        "retro": retro_out,
        "status_counts": data.status_counts(entries),
        "total": len(entries),
    }


# --------------------------------------------------------------------------- /api/cve/<id>/patterns


def _role_item(item: dict, fields: tuple[str, ...]) -> list[dict]:
    out = []
    for key in fields:
        if key == "mode_effect":
            value = " · ".join(str(item[k]) for k in ("mode", "effect") if item.get(k))
            if value:
                out.append({"key": "mode · effect", "value": value})
            continue
        value = item.get(key)
        if value in (None, "", []):
            continue
        if isinstance(value, list):
            value = ", ".join(f"{v.get('type', '')} {v.get('name', '')}".strip() if isinstance(v, dict) else str(v)
                              for v in value)
        out.append({"key": key, "value": str(value), "code": key in ("snippet", "text")})
    return out


def patterns(cve_id: str) -> dict:
    e = _entry(cve_id)
    pattern = data.load_pattern(cve_id)
    if pattern is None:
        return {"missing": True, "processing": _processing(e)}
    ptype, roles = data.pattern_roles(pattern)
    vp = pattern.get("vuln_pattern", {}) or {}
    role_out = None
    if roles is not None:
        role_out = []
        for r in roles:
            subtitle = {}
            if r.key == "source" and (vp.get("source") or {}).get("status"):
                subtitle = {"status": vp["source"]["status"]}
            if r.key == "guard" and (vp.get("guard") or {}).get("types"):
                subtitle = {"guard_types": vp["guard"]["types"]}
            role_out.append({
                "key": r.key, "name": r.name, "subtitle": subtitle, "line_side": data.LINE_SIDE.get(r.key),
                "added_by_patch": r.key == "guard",
                "items": [_role_item(i, ROLE_FIELDS.get(r.key, ())) for i in r.items],
            })
    changes = (pattern.get("analysis", {}) or {}).get("changes", []) or []
    return {
        "missing": False,
        "pattern_type": ptype,
        "supported": roles is not None,
        "roles": role_out,
        "evidence": [{k: ev.get(k) for k in ("file", "line", "side", "what", "method", "snippet")}
                     for ev in vp.get("evidence", []) or [] if isinstance(ev, dict)],
        "changes": [{k: c.get(k, "") for k in CHANGE_COLUMNS} for c in changes if isinstance(c, dict)],
        "changed_files": len({c.get("file") for c in changes if isinstance(c, dict)}),
    }


# --------------------------------------------------------------------------- /api/cve/<id>/rules


def _rule_json(text: str) -> Any:
    import json
    try:
        return data.mask_abs_paths(json.loads(text))
    except ValueError:
        return text


def rules(cve_id: str) -> dict:
    e = _entry(cve_id)
    r = data.load_rule_result(cve_id)
    if r is None:
        return {"missing": True, "processing": _processing(e)}
    hit_rows = lambda hits: [{k: data.display_path(h.get(k, "")) for k in HIT_COLUMNS} for h in hits]
    return {
        "missing": False,
        "rule_id": r.rule_id, "template_id": r.template_id, "status": r.status, "reason": r.reason,
        "scm": [{"name": f.name, "text": f.text} for f in r.rule_files if f.kind == "scm"],
        "rule_json": [{"name": f.name, "data": _rule_json(f.text)} for f in r.rule_files if f.kind == "json"],
        "validation": data.mask_abs_paths(r.raw),
        "checks": {
            "before_target_hits": r.before_target_hits, "expected": len(r.expected_target_ids),
            "before_matched": r.before_matched_target_ids,
            "after_target_hits": r.after_target_hits, "after_matched": r.after_matched_target_ids,
            "other_count": r.other.count, "other_limit": r.other.limit, "other_state": r.other.state,
        },
        "limits": {"analysis_scope": r.analysis_scope, "path_sensitive": r.path_sensitive,
                   "caller_guard_checked": r.caller_guard_checked},
        "before_hits": hit_rows(r.before_hits),
        "after_hits": hit_rows(r.after_hits),
        "target_ids": r.expected_target_ids,
    }


# --------------------------------------------------------------------------- /api/cve/<id>/candidates

ROW_KEYS = {"서비스": "service", "메서드": "method", "Sink": "sink", "누락 Guard": "missing_guard", "점수": "score",
            "검토": "review", "라벨": "label", "fp 사유": "fp_reason", "회고": "retro"}


def _scan_basis(cve_id: str | None) -> dict:
    b = data.scan_basis(cve_id)
    return {"name": b.target.name if b.target else None, "branch": b.target.branch if b.target else "",
            "revision": b.revision[:8], "warnings": b.warnings}


def _detail(c: dict, labels_doc: dict | None) -> dict | None:
    """공개 후보 상세. 비공개면 None (data.candidate_detail 과 같은 판정)."""
    rows = data.candidate_detail(c, labels_doc)
    if rows is None:
        return None
    d = dict(rows)
    loc = c.get("location") or {}
    loc = loc if isinstance(loc, dict) else {}
    reach = d.get("도달성")
    return {
        "location": d.get("위치", ""),
        "side": loc.get("side") or "", "revision": str(loc.get("revision", "") or "")[:8],
        "snippet": d.get("snippet", ""), "missing_guard": d.get("missing_guard", ""), "reason": d.get("reason", ""),
        "note": d.get("라벨 note", ""), "verified": d.get("verified", ""),
        "reach": None if reach == data.REACH_DETAIL_NONE else reach,
    }


def candidates(cve_id: str) -> dict:
    e = _entry(cve_id)
    cands = data.load_candidates(cve_id)
    labels_doc = data.load_labels()
    proc = _processing(e)
    out: dict[str, Any] = {
        "scan_basis": _scan_basis(cve_id),
        "processing": proc,
        "fp_reasons": (labels_doc or {}).get("fp_reasons") or {},
        "disclosure": (labels_doc or {}).get("disclosure") or "",
        "labelers": (labels_doc or {}).get("labelers") or {},
        "rows": [], "details": [], "counts": None,
    }
    if cands is None:
        out["state"] = "not_scanned" if proc["representative"] else "not_target"
        return out
    out["state"] = "ok" if cands else "empty"
    for c in cands:
        row = {ROW_KEYS[k]: v for k, v in data.candidate_row(c, labels_doc).items()}
        row["private"] = data.is_private(c, labels_doc)
        out["rows"].append(row)
        out["details"].append(_detail(c, labels_doc))
    counts = data.label_counts(cands, labels_doc) or {}
    out["counts"] = {"total": len(cands), "tp": counts.get("tp", 0), "fp": counts.get("fp", 0),
                     "hold": counts.get("hold", 0), "private": sum(r["private"] for r in out["rows"])}
    return out


# --------------------------------------------------------------------------- /api/report


def _rows_with_keys(rows: list[dict]) -> dict:
    """data.*_rows 의 dict 목록 → {columns, rows}. 열 이름은 data.py 값 그대로 (프론트가 번역)."""
    cols: list[str] = []
    for r in rows:
        for k in r:
            if k not in cols:
                cols.append(k)
    return {"columns": cols, "rows": [[r.get(k) for k in cols] for r in rows]}


def report(cve_id: str | None = None) -> dict:
    target = data.load_scan_target()
    ev = data.load_evaluation()
    evaluation = None
    if ev is not None:
        ab = (ev.get("accuracy") or {}).get("track_A_B") or {}
        rv = ev.get("rule_validity") or {}
        fp_all = (ev.get("fp_reasons") or {}).get("all") or {}
        evaluation = {
            "aosp_revision": str(ev.get("aosp_revision", "") or "")[:8],
            "revision_matches": ev.get("revision_matches"),
            "unlabeled": len(ev.get("unlabeled") or []),
            "primary": {k: ab.get(k) for k in ("candidates", "tp", "fp", "hold", "unreviewed", "precision", "fp_rate")},
            "kappa": ev.get("kappa"),
            "rule_validity": {
                "rules_pass": rv.get("rules_pass"), "rules_scanned": rv.get("rules_scanned"),
                "inventory_total": rv.get("inventory_total"), "inventory_status": rv.get("inventory_status") or {},
                "adoption_rate_ready": rv.get("adoption_rate_ready"), "adoption_rate_target": rv.get("adoption_rate_target"),
                "target_non_historical": rv.get("target_non_historical"),
            },
            "scan": _rows_with_keys(data.scan_rows(ev)),
            "accuracy": _rows_with_keys(data.accuracy_rows(ev)),
            "fp_reasons": _rows_with_keys(data.fp_reason_rows(ev)),
            "fp_reason_chart": [{"code": k, "count": v, "desc": (ev.get("fp_reason_desc") or {}).get(k, "")}
                                for k, v in fp_all.items()],
        }
    agreement = data.load_label_agreement_result()
    agreement_doc = data.load_label_agreement()
    latest_rows = [{"CVE": cve, "판정": c.get("verdict", "–"), "확인 위치": data.checked_in_text(c),
                    "원래 위치 재탐지": c.get("rule_hits_at_original")} for cve, c in data.load_latest_checks().items()]
    retro = data.load_retro()
    reach = data.load_reach_summary()
    baseline = data.load_baseline()

    def rev_warn(result: dict | None, what: str) -> str | None:
        rev = str(((result or {}).get("summary") or {}).get("aosp_revision", "") or "")
        return data.revision_warning(rev, target, what)

    inner = {
        "latest": _rows_with_keys(latest_rows),
        "retro": None if retro is None else {"summary": _rows_with_keys(data.retro_summary_rows(retro)),
                                             "matches": _rows_with_keys(data.retro_match_rows(retro)),
                                             "source": data.RESULT_SOURCES["retro"]},
        "reach": None if reach is None else {"summary": _rows_with_keys(data.reach_summary_rows(reach)),
                                             "source": data.RESULT_SOURCES["reach"],
                                             "warning": rev_warn(reach, "도달성 결과")},
        "baseline": None if baseline is None else {
            "summary": _rows_with_keys(data.baseline_summary_rows(baseline)),
            "metrics": _rows_with_keys(data.baseline_metric_rows(baseline)[0]),
            "notes": data.baseline_metric_rows(baseline)[1],
            "rules": _rows_with_keys(data.baseline_rule_rows(baseline)),
            "source": data.RESULT_SOURCES["baseline"], "warning": rev_warn(baseline, "grep 비교 결과")},
        "agreement": None if agreement is None and agreement_doc is None else {
            "kappa": data.label_agreement_kappa(agreement),
            "rows": _rows_with_keys(data.label_agreement_rows(agreement)) if agreement else None,
            "counts": _rows_with_keys(data.label_count_rows(agreement)) if agreement else None,
            "doc": agreement_doc,
            "warning": data.revision_warning(data.label_agreement_revision(agreement), target, "라벨 일치도 결과")
            if agreement else None},
    }
    scope = data.scope_reasons()
    pub = data.load_public_report()
    per_cve_md = data.load_optional(cve_id, "report.md") if cve_id else None
    per_cve_files = [name for name, _ in data.report_files(cve_id)] if cve_id else []
    return {
        "scan_basis": _scan_basis(None),
        "evaluation": evaluation,
        "inner": inner,
        "scope": {
            "excluded": [{"code": r.code, "text": r.text, "count": r.count, "notes": r.notes} for r in scope.excluded],
            "hold": None if scope.hold is None else [{"code": r.code, "text": r.text, "count": r.count} for r in scope.hold],
        },
        "public_report": {
            "status": pub.status, "md_name": pub.md_name, "json_name": pub.json_name, "cve_count": pub.cve_count,
            "markdown": pub.markdown if pub.status == "ok" else "",
            "files": [name for name, _ in pub.files] if pub.status == "ok" else [],
        },
        "cve_report": {"cve": cve_id, "markdown": per_cve_md if isinstance(per_cve_md, str) else None,
                       "files": per_cve_files},
    }


def report_file(name: str, cve_id: str | None = None) -> tuple[str, bytes, str]:
    """내려받기. 공개용 보고서(summary.public true) 파일이거나 선택한 CVE 의 report.* 만."""
    if cve_id:
        for n, content in data.report_files(cve_id):
            if n == name:
                return f"{cve_id}-{n}", content, data.REPORT_MIME.get(n, "application/octet-stream")
        raise NotFound(name)
    pub = data.load_public_report()
    if pub.status == "ok":
        for n, content in pub.files:
            if n == name:
                return n, content, data.REPORT_MIME.get(n, "application/octet-stream")
    raise NotFound(name)
