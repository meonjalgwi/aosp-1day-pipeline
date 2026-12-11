"""중간평가 hold-out 지표: 유형 분류, 규칙 생성·차분 검증(미탐), 스캔 후보 수.

정답: evaluation/holdout/ground_truth.json (gt_type_final). 입력은 같은 폴더의
patterns/·logs/·sources/ (aosp1day extract / validate-rule 결과).

사용:
    python scripts/eval_holdout.py [--scan-root <frameworks/base>] [--scan-revision <브랜치@커밋>]
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
H = ROOT / "evaluation" / "holdout"
TYPES = ["GUARD_ADDITION", "PRECONDITION_ADDITION", "API_REPLACEMENT", "OTHER"]
SUPPORTED = set(TYPES[:3])


def kappa(x: list[str], y: list[str]) -> float:
    n = len(x)
    po = sum(a == b for a, b in zip(x, y)) / n
    cx, cy = Counter(x), Counter(y)
    pe = sum(cx[k] * cy[k] for k in set(cx) | set(cy)) / n / n
    return round((po - pe) / (1 - pe), 3)


def fleiss(rows: list[list[str]]) -> float:
    n, r = len(rows), len(rows[0])
    pj: Counter = Counter()
    ps = []
    for row in rows:
        c = Counter(row)
        pj.update(c)
        ps.append((sum(v * v for v in c.values()) - r) / (r * (r - 1)))
    pb = sum(ps) / n
    pe = sum((v / (n * r)) ** 2 for v in pj.values())
    return round((pb - pe) / (1 - pe), 3)


def validation_status(cve: str) -> tuple[str, str]:
    log = H / "logs" / f"{cve}.validate.log"
    if not log.exists():
        return "NO_RULE", "분류기가 템플릿 대상 유형으로 분류하지 않음"
    text = log.read_text(encoding="utf-8")
    m = re.search(r"\[validate-rule\] \S+: (PASS|WARN|FAIL)\s*(\S*)", text)
    if m:
        return m.group(1), m.group(2)
    err = re.findall(r"(RULE_INPUT_ERROR[^\n]*|SOURCE_PAIR_NOT_FOUND[^\n]{0,80})", text)
    return "ERROR", (err[-1] if err else text.strip().splitlines()[-1])[:120]


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan-root")
    ap.add_argument("--scan-revision", default="")
    a = ap.parse_args()
    g = json.loads((H / "ground_truth.json").read_text(encoding="utf-8"))
    cases = g["cases"]
    rows = []
    for c in cases:
        p = json.loads((H / "patterns" / f"{c['cve']}.json").read_text(encoding="utf-8"))
        st, why = validation_status(c["cve"])
        rows.append(dict(cve=c["cve"], gt=c["gt_type_final"], tool=p["vuln_pattern"]["pattern_type"],
                         template=p.get("analysis", {}).get("suggested_template"), validation=st, detail=why))

    # 1. 라벨 신뢰도
    labs = {k: [c[k] for c in cases] for k in ("label_claude_pre", "label_gemini", "label_chatgpt", "label_claude_agent")}
    final = [c["gt_type_final"] for c in cases]
    rel = {"fleiss_4": fleiss([[c[k] for k in labs] for c in cases]),
           "fleiss_3_llm": fleiss([[c[k] for k in list(labs)[1:]] for c in cases]),
           "claude_pre_vs": {k: kappa(labs["label_claude_pre"], v) for k, v in labs.items() if k != "label_claude_pre"},
           "final_vs": {k: kappa(final, v) for k, v in labs.items()}}

    # 2. 유형 분류
    acc = sum(r["gt"] == r["tool"] for r in rows)
    conf = Counter((r["gt"], r["tool"]) for r in rows)
    per = {t: {"precision": round(conf[(t, t)] / max(1, sum(v for (g_, p_), v in conf.items() if p_ == t)), 3),
               "recall": round(conf[(t, t)] / max(1, sum(v for (g_, p_), v in conf.items() if g_ == t)), 3)}
           for t in TYPES}
    alt = sum((r["gt"] if r["cve"] != "CVE-2025-48558" else "GUARD_ADDITION") == r["tool"] for r in rows)

    # 3. 규칙 생성·차분 검증
    sup = [r for r in rows if r["gt"] in SUPPORTED]
    tried = [r for r in rows if r["template"]]
    vs = Counter(r["validation"] for r in tried)
    recall_pass = sum(r["validation"] == "PASS" for r in sup)
    recall_pw = sum(r["validation"] in ("PASS", "WARN") for r in sup)
    other_passed = [r["cve"] for r in rows if r["gt"] == "OTHER" and r["validation"] in ("PASS", "WARN")]

    res = {"n": len(rows), "labels": rel,
           "classification": {"correct": acc, "accuracy": round(acc / len(rows), 3),
                              "accuracy_if_H08_GUARD": round(alt / len(rows), 3),
                              "per_type": per, "confusion": {f"{k[0]}->{k[1]}": v for k, v in sorted(conf.items())}},
           "validation": {"rules_tried": len(tried), "status": dict(vs),
                          "adoption_rate": round(vs["PASS"] / max(1, len(tried)), 3),
                          "supported_gt": len(sup), "fix_site_found_pass": recall_pass,
                          "fix_site_recall_pass": round(recall_pass / len(sup), 3),
                          "fix_site_recall_pass_or_warn": round(recall_pw / len(sup), 3),
                          "other_passed_validation": other_passed},
           "cases": rows}

    if a.scan_root:
        from aosp1day.config import Config
        from aosp1day.ruleengine.scanner import scan, write
        cfg = Config.load(ROOT / "config.example.yaml")
        passed = [r["cve"] for r in rows if r["validation"] == "PASS"]
        sr = scan(passed, aosp_root=Path(a.scan_root), paths_for=cfg.scan.paths_for, expected_revision="",
                  patterns_dir=H / "patterns", sources_dir=H / "sources", output_root=H / "output",
                  max_other_hits=0)
        # 후보 위치는 검토 전이라 커밋하지 않는다 (L5, #79). 집계는 evaluation.json 의 scan 에 남음
        write(sr, ROOT / "output" / "holdout" / "candidates.json")
        res["scan"] = {"revision": a.scan_revision or sr.aosp_revision,
                       "rules": [{k: r.get(k) for k in ("cve", "template_id", "files_in_scope", "files_parsed", "candidates")}
                                 for r in sr.rules],
                       "excluded": sr.excluded, "candidates": len(sr.candidates)}

    (H / "evaluation.json").write_text(json.dumps(res, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    with open(H / "cases.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    print(json.dumps({k: v for k, v in res.items() if k != "cases"}, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
