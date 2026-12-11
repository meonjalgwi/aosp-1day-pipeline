"""단순 이름 검색(grep) 대비 비교 (#67).

규칙마다 Sink API 이름(key_names)을 같은 스캔 범위에서 `이름(` 로 검색한 결과와
도구의 스캔 후보·도달성 필터 후 후보를 비교한다.

  python scripts/baseline_grep.py --aosp-root <frameworks/base> [--reach output/reach/rows.json]

--reach 에는 scripts/eval_reach.py 의 rows 파일(--rows-out, 후보별 행)을 준다. 집계만 있는
evaluation/reach/result.json 은 쓸 수 없다 (L5, #65).

라벨은 도구 후보에만 붙어 있으므로, 검색 결과 중 도구가 고르지 않은 곳은 '미검토'로 센다.
지표 (#71 리뷰): grep 은 '확인된 tp·hold 비율'만 낸다 (미검토가 많아 Precision 을 정할 수 없음).
스캔·도달성 후는 확정 tp Precision 과 hold 를 포함한 상한을 따로 낸다.
L5: tp/hold 위치는 출력하지 않는다.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
DROP_STATUSES = ("none", "guarded")   # aosp1day.analysis.reach (#65) 와 같은 기준
from aosp1day.ruleengine.scanner import scan_files  # noqa: E402

_COMMENT = re.compile(r"^\s*(//|\*|/\*)")


def grep_hits(root: Path, files: list[str], names: list[str]) -> list[tuple[str, int]]:
    pat = re.compile(r"\b(?:" + "|".join(map(re.escape, names)) + r")\s*\(")
    out = []
    for rel in files:
        try:
            lines = (root / rel).read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, 1):
            if pat.search(line) and not _COMMENT.match(line):
                out.append((rel, i))
    return out


def rate(n, d):
    return round(n / d, 4) if d else None


def summarize(rows: list[dict], reach_used: bool) -> dict:
    """지표 (#71 리뷰): grep 은 라벨이 없는 곳이 많아 Precision 을 정할 수 없으므로 '확인된 tp·hold 비율'만,
    스캔·도달성 후는 모든 후보에 라벨이 있으므로 확정 tp Precision 과 hold 를 포함한 상한을 따로 쓴다."""
    tot = {k: sum(r[k] or 0 for r in rows) for k in ("grep_hits", "scan_candidates", "after_reach", "tp", "hold", "fp",
                                                       "tp_after_reach", "tp_hold_after_reach")}
    known = tot["tp"] + tot["hold"]
    return dict(tot, reach_used=reach_used, metrics={
        "grep": {"known_tp_hold_rate": rate(known, tot["grep_hits"]),
                 "note": "grep 결과 대부분이 미검토라 Precision 은 정할 수 없음 (미검토에 tp 가 있으면 더 높아짐)"},
        "scan": {"confirmed_tp_precision": rate(tot["tp"], tot["scan_candidates"]),
                 "tp_hold_upper_bound": rate(known, tot["scan_candidates"])},
        "reach": {"confirmed_tp_precision": rate(tot["tp_after_reach"], tot["after_reach"]),
                  "tp_hold_upper_bound": rate(tot["tp_hold_after_reach"], tot["after_reach"])} if reach_used else None,
    }, review_reduction={"scan_vs_grep": rate(tot["grep_hits"] - tot["scan_candidates"], tot["grep_hits"]),
                         "reach_vs_grep": rate(tot["grep_hits"] - tot["after_reach"], tot["grep_hits"])
                         if reach_used else None})


def rule_key(rule: dict) -> dict:
    """grep 수에 영향을 주는 규칙 입력: 템플릿, 검색 이름(정렬), 스캔 범위(정렬)와 그 해시."""
    key = {"template_id": rule.get("template_id"), "key_names": sorted(rule.get("key_names") or []),
           "scan_paths": sorted(rule.get("scan_paths") or [])}
    key["rule_hash"] = hashlib.sha256(json.dumps(key, sort_keys=True).encode()).hexdigest()[:16]
    return key


def git_head(root: Path) -> str:
    return subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aosp-root", help="frameworks/base (grep 을 새로 할 때 필요)")
    ap.add_argument("--grep-from", help="이전 결과 JSON 의 grep 수를 다시 씀 (AOSP 소스 없이 도달성 결과만 바꿔 재계산)")
    ap.add_argument("--candidates", default=str(ROOT / "examples/output/candidates.json"))
    ap.add_argument("--labels", default=str(ROOT / "examples/output/labels.json"))
    ap.add_argument("--reach", default=str(ROOT / "output/reach/rows.json"),
                    help="scripts/eval_reach.py 의 rows 파일 (--rows-out). 파일이 없으면 도달성 단계 생략")
    ap.add_argument("--out", default=str(ROOT / "evaluation/baseline/result.json"))
    a = ap.parse_args()
    if not a.aosp_root and not a.grep_from:
        ap.error("--aosp-root 또는 --grep-from 이 필요합니다")
    doc = json.loads(Path(a.candidates).read_text(encoding="utf-8"))
    cands = doc["candidates"]
    labels = json.loads(Path(a.labels).read_text(encoding="utf-8"))["labels"]
    reach_p = Path(a.reach)
    reach_doc = json.loads(reach_p.read_text(encoding="utf-8")) if reach_p.is_file() else None
    if reach_doc is None:
        print(f"참고: {reach_p} 가 없어 도달성 단계를 생략합니다", file=sys.stderr)
    elif "rows" not in reach_doc:
        print(f"중단: {reach_p} 에 후보별 rows 가 없습니다. evaluation/reach/result.json 은 집계만 담습니다 (L5).\n"
              "  scripts/eval_reach.py 의 --rows-out 파일(기본 output/reach/rows.json)을 --reach 에 주세요.",
              file=sys.stderr)
        return 2
    reach = {r["id"]: r["status"] for r in reach_doc["rows"]} if reach_doc else {}
    prev = {r["cve"]: r for r in json.loads(Path(a.grep_from).read_text(encoding="utf-8"))["rules"]} \
        if a.grep_from else {}
    root = Path(a.aosp_root) if a.aosp_root else None

    # revision 확인 (#71 리뷰): AOSP 소스·후보·도달성 결과가 같은 revision 이어야 비교가 성립
    revs = {"candidates": doc.get("aosp_revision", ""),
            "reach": (reach_doc or {}).get("summary", {}).get("aosp_revision", ""),
            "aosp_root": git_head(root) if root else "",
            "grep_from": json.loads(Path(a.grep_from).read_text(encoding="utf-8"))["summary"].get("aosp_revision", "")
            if a.grep_from else ""}
    short = {k: v[:12] for k, v in revs.items() if v}
    if len(set(short.values())) > 1:
        print(f"중단: 입력의 AOSP revision 이 다릅니다 {short}", file=sys.stderr)
        return 2

    rows = []
    for rule in doc["rules"]:
        cve = rule["cve"]
        if root:
            files = scan_files(root, rule["scan_paths"])
            hits = grep_hits(root, files, rule["key_names"])
            n_files, n_hits, n_hit_files = len(files), len(hits), len({f for f, _ in hits})
        else:
            # 재사용 무결성 (#71 2차 리뷰): 규칙 입력이 이전 결과와 같아야 grep 수를 다시 쓸 수 있음
            p = prev.get(cve)
            cur = rule_key(rule)
            if p is None:
                print(f"중단: --grep-from 에 {cve} 행이 없습니다", file=sys.stderr)
                return 2
            diff = [k for k in ("template_id", "key_names") if (sorted(p[k]) if k == "key_names" else p[k]) != cur[k]]
            if "scan_paths" in p and sorted(p["scan_paths"]) != cur["scan_paths"]:
                diff.append("scan_paths")
            if "rule_hash" in p and p["rule_hash"] != cur["rule_hash"] and not diff:
                diff.append("rule_hash")
            if diff:
                print(f"중단: {cve} 규칙 입력이 이전 결과와 다릅니다 ({', '.join(diff)}). --aosp-root 로 grep 을 다시 하세요",
                      file=sys.stderr)
                return 2
            n_files, n_hits, n_hit_files = p["files_in_scope"], p["grep_hits"], p["grep_files"]
        mine = [c for c in cands if c["cve_id"] == cve]
        kept = [c for c in mine if reach.get(c["id"]) not in DROP_STATUSES] if reach else mine
        def lab(cs, x): return sum(labels.get(c["id"], {}).get("label") == x for c in cs)
        rows.append({
            "cve": cve, **rule_key(rule),
            "files_in_scope": n_files, "grep_hits": n_hits, "grep_files": n_hit_files,
            "scan_candidates": len(mine), "after_reach": len(kept) if reach else None,
            "tp": lab(mine, "tp"), "hold": lab(mine, "hold"), "fp": lab(mine, "fp"),
            "tp_after_reach": lab(kept, "tp") if reach else None,
            "tp_hold_after_reach": (lab(kept, "tp") + lab(kept, "hold")) if reach else None,
        })
        print(f"{cve} {rule['template_id']:10} grep {n_hits:5} -> scan {len(mine):3} -> reach {rows[-1]['after_reach']}",
              flush=True)

    summary = dict(summarize(rows, bool(reach)), aosp_revision=next(iter(revs[k] for k in revs if revs[k]), ""),
                   revisions=revs)
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"summary": summary, "rules": rows}, ensure_ascii=False, indent=2),
                           encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
