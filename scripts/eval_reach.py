"""M3 도달성 필터 효과 측정: 라벨이 붙은 후보(examples/output) 기준 제거 전·후 비교.

후보 파일의 file/method 를 --aosp-root 트리에서 다시 찾아 분석한다 (라벨 트리와 revision 이 달라도 됨).
L5: tp/hold 후보의 경로는 출력하지 않고 상태만 기록한다.

  python scripts/eval_reach.py --aosp-root <frameworks/base> [--out evaluation/reach/result.json] [--rows-out output/reach/rows.json]

L5: --out(커밋하는 파일)에는 집계만 쓴다. 후보별 상태·호출 경로는 --rows-out(output/, 커밋 안 함)에 쓰고,
report-candidates·rank-candidates·baseline_grep 의 --reach 에는 이 rows 파일을 준다.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from aosp1day.analysis.reach import DROP_STATUSES, ReachAnalyzer, required_guards  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aosp-root", required=True)
    ap.add_argument("--candidates", default=str(ROOT / "examples/output/candidates.json"))
    ap.add_argument("--labels", default=str(ROOT / "examples/output/labels.json"))
    ap.add_argument("--out", default=str(ROOT / "evaluation/reach/result.json"), help="집계만 (커밋용)")
    ap.add_argument("--rows-out", default=str(ROOT / "output/reach/rows.json"), help="후보별 행 (커밋 금지)")
    a = ap.parse_args()
    root = Path(a.aosp_root)
    doc = json.loads(Path(a.candidates).read_text(encoding="utf-8"))
    cands = doc["candidates"] if isinstance(doc, dict) else doc
    labels = json.loads(Path(a.labels).read_text(encoding="utf-8"))["labels"]
    ra = ReachAnalyzer(root, scan_globs=["services/*/java/com/android/server/**/*.java", "core/java/android/**/*.java"],
                       aidl_globs=["core/java/android/**/*.aidl"])
    rows = []
    for c in cands:
        lab = labels.get(c["id"], {})
        row = {"id": c["id"], "cve_id": c["cve_id"], "label": lab.get("label"), "fp_reason": lab.get("fp_reason")}
        p, name = root / c["file"], c["method"].split("(")[0]
        ms = [m for m in ra.methods(p) if m.name == name
              and m.cls.split(".")[-1] == c["cls"].split(".")[-1]] if p.is_file() else []
        if not ms:
            row["status"] = "not_in_tree"
        else:
            m = ms[0]
            lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
            api = c.get("api", "").split(".")[-1].split("(")[0]
            ln = next((i + 1 for i in range(m.start_line - 1, m.end_line) if api and api + "(" in lines[i]),
                      m.end_line - 1)
            r = ra.analyze(c["file"], m.signature, ln, required_guards(c)).to_dict()
            row["status"] = r["status"]
            row["paths"] = {k: r[k] for k in ("open_paths", "entry_guarded_paths", "guard_stopped_paths")}
            if row["label"] == "fp":
                row["call_path"] = [f"{h['cls'].split('.')[-1]}.{h['method']}" for h in r["call_path"]]
        rows.append(row)
        print(row["cve_id"], row["label"], row["status"], flush=True)

    rev = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    an = [r for r in rows if r["status"] != "not_in_tree"]
    def cnt(rs, lab): return sum(r["label"] == lab for r in rs)
    dropped = [r for r in an if r["status"] in DROP_STATUSES]
    summary = {
        "aosp_revision": rev, "candidates": len(rows), "analyzed": len(an),
        "status": {s: sum(r["status"] == s for r in rows) for s in sorted({r["status"] for r in rows})},
        "fp_analyzed": cnt(an, "fp"), "fp_dropped": cnt(dropped, "fp"),
        "tp_hold_analyzed": cnt(an, "tp") + cnt(an, "hold"), "tp_hold_dropped": cnt(dropped, "tp") + cnt(dropped, "hold"),
        "fp_dropped_by_reason": {},
    }
    for r in dropped:
        if r["label"] == "fp":
            summary["fp_dropped_by_reason"][r["fp_reason"]] = summary["fp_dropped_by_reason"].get(r["fp_reason"], 0) + 1
    Path(a.rows_out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.rows_out).write_text(json.dumps({"summary": summary, "rows": rows}, ensure_ascii=False, indent=2),
                                encoding="utf-8")
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps({"summary": summary, "rows_file": "output/reach/rows.json (커밋 안 함, L5)"},
                                      ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(summary, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
