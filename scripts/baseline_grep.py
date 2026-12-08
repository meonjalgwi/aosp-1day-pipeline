"""단순 이름 검색(grep) 대비 비교 (#67).

규칙마다 Sink API 이름(key_names)을 같은 스캔 범위에서 `이름(` 로 검색한 결과와
도구의 스캔 후보·도달성 필터 후 후보를 비교한다.

  python scripts/baseline_grep.py --aosp-root <frameworks/base> [--reach evaluation/reach/result.json]

라벨은 도구 후보에만 붙어 있으므로, 검색 결과 중 도구가 고르지 않은 곳은 '미검토'로 센다.
검색 결과의 Precision 상한 = (알려진 tp+hold) / 검색 결과 수 (미검토에 다른 tp 가 없다고 볼 때).
L5: tp/hold 위치는 출력하지 않는다.
"""
import argparse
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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aosp-root", required=True)
    ap.add_argument("--candidates", default=str(ROOT / "examples/output/candidates.json"))
    ap.add_argument("--labels", default=str(ROOT / "examples/output/labels.json"))
    ap.add_argument("--reach", default=str(ROOT / "evaluation/reach/result.json"),
                    help="scripts/eval_reach.py 결과 (없으면 도달성 단계 생략)")
    ap.add_argument("--out", default=str(ROOT / "evaluation/baseline/result.json"))
    a = ap.parse_args()
    root = Path(a.aosp_root)
    doc = json.loads(Path(a.candidates).read_text(encoding="utf-8"))
    cands = doc["candidates"]
    labels = json.loads(Path(a.labels).read_text(encoding="utf-8"))["labels"]
    reach_p = Path(a.reach)
    reach = {r["id"]: r["status"] for r in json.loads(reach_p.read_text(encoding="utf-8"))["rows"]} \
        if reach_p.is_file() else {}

    rows = []
    for rule in doc["rules"]:
        cve = rule["cve"]
        files = scan_files(root, rule["scan_paths"])
        hits = grep_hits(root, files, rule["key_names"])
        mine = [c for c in cands if c["cve_id"] == cve]
        kept = [c for c in mine if reach.get(c["id"]) not in DROP_STATUSES] if reach else mine
        def lab(cs, x): return sum(labels.get(c["id"], {}).get("label") == x for c in cs)
        known = lab(mine, "tp") + lab(mine, "hold")
        rows.append({
            "cve": cve, "template_id": rule["template_id"], "key_names": rule["key_names"],
            "files_in_scope": len(files), "grep_hits": len(hits), "grep_files": len({f for f, _ in hits}),
            "scan_candidates": len(mine), "after_reach": len(kept) if reach else None,
            "tp": lab(mine, "tp"), "hold": lab(mine, "hold"), "fp": lab(mine, "fp"),
            "tp_hold_after_reach": (lab(kept, "tp") + lab(kept, "hold")) if reach else None,
            "grep_precision_upper": round(known / len(hits), 4) if hits else None,
        })
        print(f"{cve} {rule['template_id']:10} grep {len(hits):5} -> scan {len(mine):3} -> reach {rows[-1]['after_reach']}",
              flush=True)

    tot = {k: sum(r[k] or 0 for r in rows) for k in ("grep_hits", "scan_candidates", "after_reach", "tp", "hold", "fp",
                                                       "tp_hold_after_reach")}
    known = tot["tp"] + tot["hold"]
    summary = dict(tot, aosp_revision=subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"],
                                                    capture_output=True, text=True).stdout.strip(),
                   reach_used=bool(reach),
                   precision_upper={"grep": round(known / tot["grep_hits"], 4) if tot["grep_hits"] else None,
                                    "scan": round(known / tot["scan_candidates"], 4) if tot["scan_candidates"] else None,
                                    "reach": round(tot["tp_hold_after_reach"] / tot["after_reach"], 4)
                                    if reach and tot["after_reach"] else None},
                   review_reduction={"scan_vs_grep": round(1 - tot["scan_candidates"] / tot["grep_hits"], 4)
                                     if tot["grep_hits"] else None,
                                     "reach_vs_grep": round(1 - tot["after_reach"] / tot["grep_hits"], 4)
                                     if reach and tot["grep_hits"] else None})
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"summary": summary, "rules": rows}, ensure_ascii=False, indent=2),
                           encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
