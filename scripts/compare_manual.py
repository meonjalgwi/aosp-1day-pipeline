"""M2 자동 추출 결과를 수동 정답과 비교해 정확도·불일치 목록을 만든다 (2주차 B 할 일 5번).

수동 정답
- baselines/ground_truth.json 의 manual (기준선 2건)
- dataset/cve_inventory.json 의 manual_answer (#57, READY 건)

비교 항목 (변경 메서드 단위)
- 변경 메서드 집합 (file, signature), 역할(changed·helper), 유형(pattern_type)
- 범위 before·after (start_line·end_line)
- 추가 Guard (type, api, line) / 추가 조건 (text, line) / 교체 호출 (name, argc, line)
- 탐지 위치: 규칙의 패치 전 탐지(before_hits)가 정답 sink_line 과 같은지 (validate-rule)

    python scripts/compare_manual.py [--inventory dataset/cve_inventory.json] [--out baselines/comparison]
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aosp1day.analysis import Extractor  # noqa: E402

FIELDS = ("role", "pattern_type", "before", "after")


def manual_answers(inventory: Path) -> dict[str, dict]:
    out: dict[str, dict] = {}
    gt = json.loads((ROOT / "baselines" / "ground_truth.json").read_text(encoding="utf-8"))
    for c in gt["cases"]:
        out[c["patch"]["cve"]] = {"source": "ground_truth.json", "pattern_type": c["vuln_pattern"]["pattern_type"],
                                  **c["manual"]}
    if inventory.is_file():
        for c in json.loads(inventory.read_text(encoding="utf-8")).get("cases", []):
            ma = c.get("manual_answer") or {}
            cve = c["patch"]["cve"]
            if ma.get("changed_methods") and cve not in out:
                out[cve] = {"source": "cve_inventory.json manual_answer", "pattern_type": c.get("pattern_type", ""),
                            **ma}
    return out


def _guards(items):
    return sorted((g.get("type"), g.get("api"), g.get("line")) for g in items or [])


def _conds(items):
    return sorted((c.get("text"), c.get("line")) for c in items or [])


def _repl(items):
    return sorted((r.get("name"), r.get("before_argc"), r.get("after_argc"), r.get("before_line"), r.get("after_line"))
                  for r in items or [])


def _range(v):
    return None if not v else (v.get("start_line"), v.get("end_line"))


def compare_case(cve: str, manual: dict, sources: Path) -> dict:
    data = Extractor().extract(sources / cve, cve_id=cve)
    auto = {(c["file"], c["signature"]): c for c in data["analysis"]["changes"]}
    man = {(c["file"], c["signature"]): c for c in manual["changed_methods"]}
    rows, mismatches, checks, ok = [], [], 0, 0

    def check(what, key, m, a):
        nonlocal checks, ok
        checks += 1
        if m == a:
            ok += 1
        else:
            mismatches.append({"cve": cve, "method": f"{key[0].split('/')[-1]}#{key[1]}", "field": what,
                               "manual": m, "auto": a})

    check("pattern_type(CVE)", ("", "-"), manual.get("pattern_type"), data["vuln_pattern"]["pattern_type"])
    for key in sorted(set(man) | set(auto)):
        m, a = man.get(key), auto.get(key)
        if m is None or a is None:
            check("변경 메서드", key, "있음" if m else "없음", "있음" if a else "없음")
            continue
        for f in ("role", "pattern_type"):
            check(f, key, m.get(f), a.get(f))
        check("before 범위", key, _range(m.get("before")), _range(a.get("before")))
        check("after 범위", key, _range(m.get("after")), _range(a.get("after")))
        if "added_guards" in m:
            check("추가 Guard", key, _guards(m.get("added_guards")), _guards(a.get("added_guards")))
        if "added_conditions" in m:
            check("추가 조건", key, _conds(m.get("added_conditions")), _conds(a.get("added_conditions")))
        if "replaced_calls" in m:
            check("교체 호출", key, _repl(m.get("replaced_calls")), _repl(a.get("replaced_calls")))
        rows.append(key)

    # 탐지 위치: 규칙의 패치 전 탐지가 정답 sink_line 과 같은가
    det = manual.get("detection_locations") or {}
    detection = None
    if det.get("before_hits"):
        from aosp1day.ruleengine import validate_cve
        with tempfile.TemporaryDirectory() as tmp:
            pattern = Path(tmp) / "p.json"
            pattern.write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
            v = validate_cve(cve, pattern_path=pattern, sources_root=sources / cve, output_root=Path(tmp),
                             max_other_hits=0)
        want = sorted((h["file"], h["method"], h["sink_line"]) for h in det["before_hits"])
        got = sorted((h.file, h.method, h.line) for h in v.before.hits if h.target_id)
        check("탐지 위치(패치 전)", ("", "-"), want, got)
        detection = {"status": v.status, "manual": want, "auto": got}
    return {"cve": cve, "source": manual["source"], "methods": len(rows), "checks": checks, "ok": ok,
            "mismatches": mismatches, "detection": detection}


def not_compared(inventory: Path, sources: Path, compared: set[str]) -> list[dict]:
    """정답 비교를 못 한 사례와 이유 (소스·정답 없음). 수동 분류는 남겨 둔다."""
    out = []
    if not inventory.is_file():
        return out
    for c in json.loads(inventory.read_text(encoding="utf-8")).get("cases", []):
        cve = c["patch"]["cve"]
        if cve in compared:
            continue
        why = []
        if not (sources / cve).is_dir():
            why.append("sources 없음")
        if not (c.get("manual_answer") or {}).get("changed_methods"):
            why.append("수동 정답 없음")
        out.append({"cve": cve, "status": c["patch"].get("support_status", ""),
                    "manual_pattern_type": c.get("pattern_type", ""), "reason": ", ".join(why) or "-",
                    "classifier": c.get("classifier_pattern_type", ""),
                    "hold": ", ".join(h.get("code", "") if isinstance(h, dict) else str(h)
                                      for h in (c.get("hold_reasons") or []))})
    return out


def to_markdown(results: list[dict], inventory: Path, skipped: list[dict] | None = None) -> str:
    total = sum(r["checks"] for r in results)
    ok = sum(r["ok"] for r in results)
    lines = [
        "# M2 패턴 추출 정확도 (수동 정답 비교)",
        "",
        f"`python scripts/compare_manual.py` 로 생성. 수동 정답: `baselines/ground_truth.json` + `{inventory.as_posix()}` 의 `manual_answer`.",
        "",
        f"**전체: {ok}/{total} 항목 일치 ({ok / total:.1%})**" if total else "**비교할 항목 없음**",
        "",
        "| CVE | 정답 출처 | 변경 메서드 | 일치 / 항목 | 탐지 위치 |",
        "| --- | --- | --- | --- | --- |",
    ]
    for r in results:
        d = r["detection"]
        det = "정답 없음" if d is None else ("일치" if d["manual"] == d["auto"] else "불일치") + f" ({d['status']})"
        lines.append(f"| {r['cve']} | {r['source']} | {r['methods']} | {r['ok']}/{r['checks']} | {det} |")
    mm = [m for r in results for m in r["mismatches"]]
    lines += ["", "## 불일치 목록", ""]
    if not mm:
        lines.append("없음")
    else:
        lines += ["| CVE | 메서드 | 항목 | 수동 정답 | 자동 추출 |", "| --- | --- | --- | --- | --- |"]
        for m in mm:
            lines.append(f"| {m['cve']} | `{m['method']}` | {m['field']} | `{m['manual']}` | `{m['auto']}` |")
    if skipped:
        mism = [k["cve"] for k in skipped if k["classifier"] and k["classifier"] != k["manual_pattern_type"]]
        lines += ["", "## 비교하지 못한 사례", "",
                  "\"분류기 결과\" 는 인벤토리의 `classifier_pattern_type` (M2 분류기 결과) 입니다. "
                  f"수동 분류와 다른 {len(mism)}건({', '.join(mism) or '-'})이 분류 불일치 목록입니다.", "",
                  "| CVE | 상태 | 수동 분류 | 분류기 결과 | 이유 | 보류 사유 코드 |", "| --- | --- | --- | --- | --- | --- |"]
        for k in skipped:
            lines.append(f"| {k['cve']} | {k['status']} | {k['manual_pattern_type']} | {k['classifier'] or '-'} | "
                         f"{k['reason']} | {k['hold'] or '-'} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--inventory", default=str(ROOT / "dataset" / "cve_inventory.json"))
    ap.add_argument("--sources", default=str(ROOT / "sources"))
    ap.add_argument("--out", default=str(ROOT / "baselines" / "comparison"))
    args = ap.parse_args(argv)
    inventory, sources = Path(args.inventory), Path(args.sources)
    results = []
    for cve, manual in sorted(manual_answers(inventory).items()):
        if not (sources / cve).is_dir():
            print(f"[compare] {cve}: sources 없음, 건너뜀")
            continue
        results.append(compare_case(cve, manual, sources))
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.with_suffix(".json").write_text(json.dumps({"compared": results, "not_compared": not_compared(
        inventory, sources, {r["cve"] for r in results})}, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    try:
        inv_label = inventory.resolve().relative_to(ROOT)
    except ValueError:
        inv_label = Path("dataset/cve_inventory.json")
    skipped = not_compared(inventory, sources, {r["cve"] for r in results})
    out.with_suffix(".md").write_text(to_markdown(results, inv_label, skipped), encoding="utf-8")
    for r in results:
        print(f"[compare] {r['cve']}: {r['ok']}/{r['checks']} 일치, 불일치 {len(r['mismatches'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
