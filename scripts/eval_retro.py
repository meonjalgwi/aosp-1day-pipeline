#!/usr/bin/env python3
"""M11 회고 검증: 과거 공개 릴리스에서 그 시점까지의 규칙으로 스캔해, 이후 공지 패치가 고친 위치를 미리 잡는지 본다.

    python scripts/eval_retro.py --old-tree <과거 릴리스 frameworks/base 체크아웃> \
        --rules CVE-2023-40105 CVE-2023-40094 CVE-2023-40111 CVE-2023-40109 CVE-2024-0037 \
        --later evaluation/holdout2 [--out evaluation/retro/result.json] [--rows-out output/retro/rows.json]

설계 (docs/design.md §11 retro_eval, L3)
- LLM 끔. 규칙은 기준 시점 이전에 커밋된 CVE 의 seed 규칙만 (--rules). 규칙·코드는 측정 전에 고정.
- 이후 공지 패치(--later 의 ground_truth.json cases + sources/<CVE>/patch.diff)마다 과거 트리에 결함이 남아 있는지
  `git apply --check` 로 판정: 그대로 적용됨 = bug_present, 역적용됨 = fixed, 둘 다 아님 = diverged.
- 이후 패치가 바꾼 메서드(패치 전 원본 기준)와 후보를 비교: method 일치 / file 일치.
- L5: --out 에는 집계와 "어느 이후 CVE 와 어느 수준으로 일치했는지"만 쓰고, 후보 위치는 --rows-out(커밋 안 함)에.
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
SCOPE = ("services/", "core/java/android/")


def applicability(tree: Path, diff: Path) -> str:
    files = [l[6:].strip() for l in diff.read_text(encoding="utf-8", errors="replace").splitlines()
             if l.startswith("+++ b/")]
    if not any(f.startswith(SCOPE) for f in files):
        return "out_of_scope"
    inc = [f"--include={p}*" for p in SCOPE]
    run = lambda *a: subprocess.run(["git", "-C", str(tree), "apply", "--check", *a, *inc, str(diff.resolve())],
                                    capture_output=True).returncode == 0
    return "bug_present" if run() else "fixed" if run("-R") else "diverged"


def changed_methods(case_dir: Path) -> set[tuple[str, str]]:
    from aosp1day.analysis.java_ast import parse_methods
    lines: dict[str, set[int]] = {}
    cur = old = None
    for l in (case_dir / "patch.diff").read_text(encoding="utf-8", errors="replace").splitlines():
        if l.startswith("--- a/"):
            cur, old = l[6:], None
            continue
        if l.startswith("+++ "):
            continue
        m = re.match(r"@@ -(\d+)", l)
        if m:
            old = int(m.group(1))
            continue
        if cur is None or old is None:
            continue
        if l.startswith("-"):
            lines.setdefault(cur, set()).add(old)
            old += 1
        elif l.startswith("+"):
            lines.setdefault(cur, set()).add(old)
        else:
            old += 1
    out = set()
    for f, ls in lines.items():
        bf = case_dir / "before" / f
        if f.endswith(".java") and bf.is_file():
            out |= {(f, m.name) for m in parse_methods(bf) if any(m.start_line <= x <= m.end_line for x in ls)}
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--old-tree", required=True)
    ap.add_argument("--rules", nargs="+", required=True)
    ap.add_argument("--later", default=str(ROOT / "evaluation/holdout2"))
    ap.add_argument("--scan-out", default=str(ROOT / "output/retro/scan"))
    ap.add_argument("--out", default=str(ROOT / "evaluation/retro/result.json"))
    ap.add_argument("--rows-out", default=str(ROOT / "output/retro/rows.json"))
    ap.add_argument("--workers", type=int, default=4)
    a = ap.parse_args(argv)

    tree = Path(a.old_tree)
    rev = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    later = Path(a.later)
    cases = json.loads((later / "ground_truth.json").read_text(encoding="utf-8"))["cases"]
    missing = [c["cve"] for c in cases if not (later / "sources" / c["cve"] / "before").is_dir()]
    if missing:
        print(f"[retro] 이후 CVE 원본이 없습니다 ({len(missing)}건). scripts/eval_holdout2.py --source-repo 로 먼저 받으세요",
              file=sys.stderr)
        return 2

    status = {c["cve"]: applicability(tree, later / "sources" / c["cve"] / "patch.diff") for c in cases}
    changed: dict[tuple[str, str], set[str]] = {}
    for c in cases:
        for k in changed_methods(later / "sources" / c["cve"]):
            changed.setdefault(k, set()).add(c["cve"])

    scan_out = Path(a.scan_out)
    r = subprocess.run([sys.executable, "-m", "aosp1day", "scan-rules", *a.rules, "--aosp-root", str(tree),
                        "--allow-revision-mismatch", "--workers", str(a.workers), "--output-root", str(scan_out)],
                       cwd=ROOT, capture_output=True, text=True)
    print(r.stdout.strip(), file=sys.stderr)
    if r.returncode != 0:
        print(r.stderr, file=sys.stderr)
        return r.returncode
    cands = json.loads((scan_out / "candidates.json").read_text(encoding="utf-8"))["candidates"]

    files = {f for f, _ in changed}
    rows, matches = [], []
    for x in cands:
        key = (x["file"], x["method"].split("(")[0])
        if key in changed:
            lvl, cves = "method", changed[key]
        elif x["file"] in files:
            lvl, cves = "file", {cv for (f, _), s in changed.items() if f == x["file"] for cv in s}
        else:
            lvl, cves = None, set()
        rows.append({"id": x["id"], "rule_cve": x["cve_id"], "file": x["file"], "method": x["method"],
                     "line": x["line"], "match": lvl, "later_cves": sorted(cves)})
        if lvl:
            matches += [{"rule_cve": x["cve_id"], "later_cve": cv, "level": lvl, "later_status": status[cv]}
                        for cv in sorted(cves)]

    summary = {
        "old_revision": rev, "rules": a.rules, "llm": False,
        "later_cases": len(cases), "later_status": dict(Counter(status.values())),
        "candidates": len(cands), "candidates_by_rule": dict(Counter(x["cve_id"] for x in cands)),
        "method_matches": sum(m["level"] == "method" for m in matches),
        "file_matches": sum(m["level"] == "file" for m in matches),
        "matches": matches,
    }
    for p, obj in ((a.rows_out, {"summary": summary, "later_status": status, "rows": rows}),
                   (a.out, {"summary": summary, "later_status": status,
                            "rows_file": "output/retro/rows.json (커밋 안 함, L5)"})):
        Path(p).parent.mkdir(parents=True, exist_ok=True)
        Path(p).write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps({k: v for k, v in summary.items() if k != "matches"}, ensure_ascii=False, indent=1))
    print(f"[retro] 메서드 일치 {summary['method_matches']}, 파일 일치 {summary['file_matches']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
