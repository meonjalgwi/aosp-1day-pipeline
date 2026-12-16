"""M9. 후보 보고서 (#68).

입력: M6 candidates.json (+ labels.json, M3 도달성 결과, patterns/<CVE>.json)
출력: report.md (사람이 읽는 보고서) + report.json (대시보드·발표용 묶음)

공개용(public=True)은 docs/limitations.md L5 를 따른다.
  - fp 로 확인된 후보만 위치·코드를 남긴다.
  - tp·hold·미검토 후보는 파일·클래스·메서드·줄·코드 조각·호출 경로·메모를 지우고 CVE·규칙·판정만 남긴다.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path
from typing import Any

from .ruleengine.scanner import missing_text

LABEL_KO = {"tp": "정탐(tp)", "hold": "판단 보류(hold)", "fp": "오탐(fp)", None: "미검토"}
REACH_KO = {
    "resolved": "Binder 진입점에서 필요한 검사 없이 도달 (진입점의 호출자 제한도 없음)",
    "restricted": "필요한 검사는 없지만 진입점이 호출자를 제한함 (권한·시스템 전용) - 일반 앱 경로 아님",
    "guarded": "확인한 경로가 모두 필요한 검사로 막힘",
    "none": "Binder 진입점까지 가는 경로 없음",
    "unknown": "판단 못 함 (콜백·Handler·탐색 상한 등)",
}
LOCATION_KEYS = ("file", "cls", "method", "line", "snippet", "receiver", "call_path", "present_guards",
                 "entry_restrictions", "note")
FILTERED = ("none", "guarded")   # 도달성 필터에서 떨어지는 상태 (목록에는 남김)
MASK = "(비공개: L5)"


def load_json(p: Path | str | None) -> Any:
    if not p:
        return None
    p = Path(p)
    return json.loads(p.read_text(encoding="utf-8")) if p.is_file() else None


def patch_evidence(pattern: dict | None) -> dict:
    """원래 CVE 패치가 무엇을 고쳤는지 (공개된 패치라 마스킹하지 않음)."""
    if not pattern:
        return {}
    patch, vp = pattern.get("patch", {}), pattern.get("vuln_pattern", {})
    added: list[str] = []
    for loc in (vp.get("guard") or {}).get("locations", []) or []:
        added.append(f"{Path(loc['file']).name}:{loc.get('line', '')} {loc.get('snippet', loc.get('api', ''))}")
    for pre in vp.get("precondition") or []:
        added.append(f"{Path(pre['file']).name}:{pre.get('line', '')} if ({pre.get('text', '')}) {pre.get('exit', '')}")
    for s in vp.get("safe_api") or []:
        added.append(f"{Path(s['file']).name}:{s.get('line', '')} {s.get('snippet', s.get('name', ''))}")
    return {"commit": patch.get("commit", ""), "repository": patch.get("repository", ""),
            "pattern_type": vp.get("pattern_type", ""), "added": added}


def reach_of(c: dict, reach_rows: dict[str, dict]) -> dict:
    """후보에 M3 필드(reachability 또는 filters.reach)가 있으면 그것을 쓴다 (unknown 이어도 판단 못 한 이유를 살림).
    외부 평가 결과(scripts/eval_reach.py, 상태만)는 후보에 M3 필드가 아예 없을 때만 쓴다 (#70 리뷰 1)."""
    fr = (c.get("filters") or {}).get("reach")
    if "reachability" in c or fr is not None:
        return {"status": c.get("reachability"), "call_path": c.get("call_path") or [],
                "present_guards": c.get("present_guards") or [], "unresolved": (fr or {}).get("unresolved", []),
                "entry_restrictions": (fr or {}).get("entry_restrictions", []), "source": "candidate"}
    row = reach_rows.get(c["id"])
    if row:
        return {"status": row.get("status"), "call_path": [], "present_guards": [], "unresolved": [],
                "entry_restrictions": [], "source": "eval_reach"}
    return {"status": None, "call_path": [], "present_guards": [], "unresolved": [], "entry_restrictions": [],
            "source": None}


def revision_check(candidates_doc: dict, reach_doc: dict | None) -> dict:
    """후보와 도달성 결과가 같은 AOSP revision 에서 나왔는지 (#70 리뷰 2)."""
    cand = candidates_doc.get("aosp_revision", "") or ""
    reach = ((reach_doc or {}).get("summary") or {}).get("aosp_revision", "") if reach_doc else ""
    ok = not reach or not cand or cand[:12] == reach[:12]
    return {"candidates": cand, "reach": reach, "match": ok}


def build(candidates_doc: dict, *, labels_doc: dict | None = None, reach_doc: dict | None = None,
          patterns_dir: Path | None = None, public: bool = False) -> dict:
    labels = (labels_doc or {}).get("labels", {})
    reach_rows = {r["id"]: r for r in (reach_doc or {}).get("rows", [])}
    patterns = {}
    items = []
    for c in candidates_doc.get("candidates", []):
        cve = c["cve_id"]
        if cve not in patterns:
            patterns[cve] = patch_evidence(load_json(patterns_dir / f"{cve}.json") if patterns_dir else None)
        lab = labels.get(c["id"], {})
        r = reach_of(c, reach_rows)
        item = {
            "id": c["id"], "cve_id": cve, "rule_id": c.get("rule_id"), "template_id": c.get("template_id"),
            "file": str(c.get("file") or "").replace("\\", "/"), "cls": c.get("cls"), "method": c.get("method"), "line": c.get("line"),
            "api": c.get("api"), "receiver": c.get("receiver"), "snippet": c.get("snippet"),
            "missing": missing_text(c.get("missing_check") or {}) if c.get("missing_check") else "",
            "reason": c.get("reason", ""),
            "label": lab.get("label"), "fp_reason": lab.get("fp_reason"), "note": lab.get("note", ""),
            "reachability": r["status"], "call_path": r["call_path"], "present_guards": r["present_guards"],
            "unresolved": r["unresolved"], "entry_restrictions": r.get("entry_restrictions", []),
        }
        # 비공개 기준은 대시보드 is_private(dashboard/data.py)와 같다: fp 라도 #79 마스킹 후보(id·masked·file)면 가림 (#102)
        item["masked"] = public and (item["label"] != "fp" or ":masked-" in str(c["id"]) or bool(c.get("masked"))
                                     or c.get("file") == MASK)
        if item["masked"]:
            for k in LOCATION_KEYS:
                item[k] = [] if isinstance(item[k], list) else MASK
            item["reason"] = MASK
            item["unresolved"] = []
        items.append(item)

    rules = candidates_doc.get("rules", [])
    rev = revision_check(candidates_doc, reach_doc)
    summary = {
        "revision_check": rev,
        "aosp_revision": candidates_doc.get("aosp_revision", ""),
        "revision_matches": candidates_doc.get("revision_matches"),
        "candidates": len(items),
        "labels": dict(Counter(LABEL_KO[i["label"]] if i["label"] in LABEL_KO else i["label"] for i in items)),
        "fp_reasons": dict(Counter(i["fp_reason"] for i in items if i["fp_reason"])),
        "reachability": dict(Counter(i["reachability"] or "미측정" for i in items)),
        "after_reach_filter": sum(i["reachability"] not in FILTERED for i in items),
        "app_reachable": sum(i["reachability"] in ("resolved", "unknown") for i in items),
        "public": public,
    }
    return {"summary": summary, "rules": rules, "excluded": candidates_doc.get("excluded", []),
            "patches": patterns, "candidates": items}


def _code(s: str) -> str:
    return s.replace("`", "'")


def render_markdown(rep: dict) -> str:
    s = rep["summary"]
    out = ["# 변종 후보 보고서" + (" (공개용)" if s["public"] else ""), ""]
    out += [f"- 스캔 대상: `{s['aosp_revision'][:12]}`" + ("" if s["revision_matches"] else " (고정 revision 과 다름: 예비 결과)"),
            f"- 후보: {s['candidates']}건, 도달성 필터 후 {s['after_reach_filter']}건 "
            f"(none·guarded 제외. 목록에는 모두 표시), 일반 앱 경로 후보(resolved·unknown) {s.get('app_reachable', '-')}건",
            "- 판정: " + ", ".join(f"{k} {v}" for k, v in sorted(s["labels"].items())),
            "- 도달성: " + ", ".join(f"{k} {v}" for k, v in sorted(s["reachability"].items()))]
    rc = s.get("revision_check") or {}
    if rc and not rc.get("match"):
        out.append(f"- **주의: 후보({rc['candidates'][:12]})와 도달성 결과({rc['reach'][:12]})의 AOSP revision 이 다릅니다.**")
    if s["fp_reasons"]:
        out.append("- 오탐 이유: " + ", ".join(f"{k} {v}" for k, v in sorted(s["fp_reasons"].items(), key=lambda x: -x[1])))
    if s["public"]:
        out.append("- 공개용: 오탐으로 확인된 후보만 위치를 남기고, 나머지는 위치·코드를 지웠습니다 (책임 있는 공개, L5).")

    out += ["", "## 규칙", "", "| CVE | 템플릿 | 검증 | 파싱 파일 | 후보 |", "|---|---|---|---|---|"]
    for r in rep["rules"]:
        val = r.get("validation", "")
        if r.get("files_parsed") == 0:
            val = f"{val} · 적용 불가(스캔 대상에 규칙의 API 가 없음)"
        out.append(f"| {r['cve']} | {r['template_id']} | {val} | "
                   f"{r.get('files_parsed', '')}/{r.get('files_in_scope', '')} | {r.get('candidates', '')} |")
    for e in rep["excluded"]:
        out.append(f"- 제외: {e['cve']} {e['reason']} {e.get('detail', '')}")

    out += ["", "## 원래 CVE 패치 (근거)", ""]
    for cve, p in sorted(rep["patches"].items()):
        if not p:
            continue
        out.append(f"- **{cve}** {p['pattern_type']} `{p['commit'][:12]}` ({p['repository']})")
        out += [f"  - 추가: `{_code(a)}`" for a in p["added"][:5]]

    out += ["", "## 후보", ""]
    order = {"tp": 0, "hold": 1, None: 2, "fp": 3}
    for i, c in enumerate(sorted(rep["candidates"], key=lambda c: (order.get(c["label"], 2), c["cve_id"], str(c["file"]),
                                                                 str(c["line"]))), 1):
        loc = MASK if c["masked"] else f"`{c['file']}:{c['line']}` {c['cls']}.{c['method']}"
        out += [f"### {i}. {c['cve_id']} {LABEL_KO.get(c['label'], c['label'])}", "",
                f"- ID: `{c['id']}`", f"- 규칙: {c['rule_id']} ({c['template_id']})", f"- 위치: {loc}",
                f"- 탐지 API: `{c['api']}`", f"- 누락으로 본 검사: {c['missing'] or '-'}"]
        if not c["masked"]:
            out.append(f"- 판단 근거: {c['reason']}")
            if c["snippet"]:
                out += ["", "```java", c["snippet"], "```", ""]
        reach = c["reachability"]
        out.append(f"- 도달성: {reach or '미측정'}" + (f" ({REACH_KO[reach]})" if reach in REACH_KO else ""))
        if c["call_path"]:
            path = " → ".join(f"{h['cls'].split('.')[-1]}.{h['method'].split('(')[0]}" for h in c["call_path"])
            out.append(f"  - 호출 경로: {path}")
        if c["present_guards"]:
            out.append(f"  - 필요한 검사로 인정한 것: {', '.join(c['present_guards'])}")
        if c.get("entry_restrictions"):
            out.append(f"  - 진입점의 호출자 제한: {', '.join(c['entry_restrictions'])}")
        if c["unresolved"]:
            out.append(f"  - 판단 못 한 이유: {'; '.join(c['unresolved'][:3])}")
        if c["label"] == "fp":
            out.append(f"- 오탐 이유: {c['fp_reason']}" + (f" - {c['note']}" if c["note"] else ""))
        out.append("")

    out += ["## 한계", "",
            "- 정적 분석 결과입니다. 동적 재현으로 확인하지 않았습니다.",
            "- 도달성은 근사 판정입니다. 콜백·Handler·메서드 참조를 거치면 `unknown` 으로 남깁니다.",
            "- 판정(tp·fp·hold)은 사람이 코드를 확인해 붙였습니다 (`labels.json`).", ""]
    return "\n".join(out)


def write(rep: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    suffix = "_public" if rep["summary"]["public"] else ""
    md, js = out_dir / f"report{suffix}.md", out_dir / f"report{suffix}.json"
    md.write_text(render_markdown(rep), encoding="utf-8")
    js.write_text(json.dumps(rep, ensure_ascii=False, indent=2), encoding="utf-8")
    return [md, js]
