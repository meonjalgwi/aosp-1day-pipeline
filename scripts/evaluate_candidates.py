"""M11 평가: 스캔 후보와 라벨로 지표를 계산한다 (docs/design.md §11 평가 지표 표).

- 규칙 유효성: 규칙 채택률 = 차분 검증 PASS 규칙 / 규칙 생성 대상 CVE
- 유사 결함 탐지: 트랙·CVE 별 후보 수, 스캔 범위
- 후보 정확성: tp·fp·hold, Precision = tp / (tp + fp), 오탐률 = fp / (tp + fp), 오탐 원인별 개수
  지표는 트랙별로 따로 낸다 (scope-v2.3 K7). Track C 는 Precision 과 분리해 따로 보고 (D-13).

사용:
    python scripts/evaluate_candidates.py \
        --candidates examples/output/candidates.json --labels examples/output/labels.json \
        --inventory dataset/cve_inventory.json --out examples/output/evaluation
"""
from __future__ import annotations

import argparse
import json
from collections import Counter, defaultdict
from pathlib import Path

TRACK = {"perm_guard": "A", "api_guard": "B", "api_usage": "C"}
TRACK_NAME = {"A": "Track A 권한형 Guard", "B": "Track B 검사형", "C": "Track C API 교체형"}


def ratio(n: int, d: int) -> float | None:
    return round(n / d, 4) if d else None


def pct(x: float | None) -> str:
    return "-" if x is None else f"{x * 100:.1f}%"


def evaluate(cands: dict, labels: dict, inventory: dict | None) -> dict:
    lab = labels["labels"]
    rows = cands["candidates"]
    missing = [c["id"] for c in rows if c["id"] not in lab]

    # 규칙 유효성
    rules = cands.get("rules", [])
    passed = [r for r in rules if r.get("validation") == "PASS"]
    adoption = {"rules_scanned": len(rules), "rules_pass": len(passed)}
    if inventory:
        cases = [c["patch"] for c in inventory["cases"]]
        st = Counter(p.get("support_status") for p in cases)
        target = [p for p in cases if p.get("support_status") != "HISTORICAL"]
        adoption.update({"inventory_total": len(cases), "inventory_status": dict(st),
                         "target_non_historical": len(target),
                         "adoption_rate_ready": ratio(len(passed), st.get("READY", 0)),
                         "adoption_rate_target": ratio(len(passed), len(target))})

    # 후보 정확성 (트랙별 + 전체)
    by: dict[str, Counter] = defaultdict(Counter)
    reasons: dict[str, Counter] = defaultdict(Counter)
    per_cve: dict[str, Counter] = defaultdict(Counter)
    for c in rows:
        t = TRACK.get(c["template_id"], "?")
        l = lab.get(c["id"], {}).get("label", "unreviewed")
        for key in (t, "all"):
            by[key][l] += 1
            by[key]["candidates"] += 1
        per_cve[c["cve_id"]][l] += 1
        per_cve[c["cve_id"]]["candidates"] += 1
        if l == "fp":
            r = lab[c["id"]].get("fp_reason") or "UNSPECIFIED"
            reasons[t][r] += 1
            reasons["all"][r] += 1

    def summary(cnt: Counter) -> dict:
        tp, fp = cnt["tp"], cnt["fp"]
        return {"candidates": cnt["candidates"], "tp": tp, "fp": fp, "hold": cnt["hold"],
                "unreviewed": cnt["unreviewed"], "precision": ratio(tp, tp + fp),
                "fp_rate": ratio(fp, tp + fp)}

    tracks = {t: summary(by[t]) for t in sorted(k for k in by if k != "all")}
    a_b = by["A"] + by["B"]
    return {
        "aosp_revision": cands.get("aosp_revision"),
        "revision_matches": cands.get("revision_matches"),
        "rule_validity": adoption,
        "scan": [{k: r.get(k) for k in ("cve", "template_id", "files_in_scope", "files_parsed", "candidates")}
                 for r in rules],
        "accuracy": {"all": summary(by["all"]), "track_A_B": summary(a_b), "tracks": tracks,
                     "per_cve": {k: summary(v) for k, v in sorted(per_cve.items())}},
        "fp_reasons": {k: dict(v.most_common()) for k, v in reasons.items()},
        "fp_reason_desc": labels.get("fp_reasons", {}),
        "labelers": labels.get("labelers", {}),
        "kappa": None,
        "unlabeled": missing,
    }


def to_markdown(e: dict) -> str:
    rv = e["rule_validity"]
    acc = e["accuracy"]
    out = [f"# 후보 평가 ({(e['aosp_revision'] or '')[:12]})", "",
           "`scripts/evaluate_candidates.py` 가 만든 파일입니다. 손으로 고치지 말고 다시 생성하세요.", "",
           "## 1. 규칙 유효성", "",
           "| 항목 | 값 |", "| --- | --- |",
           f"| 스캔한 규칙 (차분 검증 PASS) | {rv['rules_pass']} / {rv['rules_scanned']} |"]
    if "inventory_total" in rv:
        st = rv["inventory_status"]
        out += [f"| 인벤토리 CVE | {rv['inventory_total']}건 (READY {st.get('READY', 0)}, NEEDS_WORK {st.get('NEEDS_WORK', 0)}, HISTORICAL {st.get('HISTORICAL', 0)}) |",
                f"| 규칙 채택률 (PASS / READY) | {pct(rv['adoption_rate_ready'])} |",
                f"| 규칙 채택률 (PASS / HISTORICAL 제외 전체) | {rv['rules_pass']} / {rv['target_non_historical']} = {pct(rv['adoption_rate_target'])} |"]
    out += ["", "## 2. 유사 결함 탐지 (후보 수·범위)", "",
            "| CVE | 템플릿 | 트랙 | 파싱 / 범위 | 후보 |", "| --- | --- | --- | --- | --- |"]
    for r in e["scan"]:
        out.append(f"| {r['cve']} | {r['template_id']} | {TRACK.get(r['template_id'], '?')} | "
                   f"{r['files_parsed']:,} / {r['files_in_scope']:,} | {r['candidates']} |")
    out += ["", "## 3. 후보 정확성", "",
            "라벨 기준: `docs/limitations.md` 라벨 판정 기준표. Precision = tp / (tp + fp), 오탐률 = fp / (tp + fp), hold 는 분모에서 뺌.", "",
            "| 구분 | 후보 | tp | fp | hold | Precision | 오탐률 |", "| --- | --- | --- | --- | --- | --- | --- |"]

    def row(name, s):
        return (f"| {name} | {s['candidates']} | {s['tp']} | {s['fp']} | {s['hold']} | "
                f"{pct(s['precision'])} | {pct(s['fp_rate'])} |")
    for t, s in acc["tracks"].items():
        out.append(row(TRACK_NAME.get(t, t), s))
    out.append(row("**Track A+B (주 지표)**", acc["track_A_B"]))
    out.append(row("전체 (참고)", acc["all"]))
    out += ["", "- Track C 는 lint 성격이라 Precision 주 지표에서 분리합니다 (scope-v2.3 K1·K7, feature-spec D-13).", "",
            "CVE 별:", "", "| CVE | 후보 | tp | fp | hold | Precision |", "| --- | --- | --- | --- | --- | --- |"]
    for k, s in acc["per_cve"].items():
        out.append(f"| {k} | {s['candidates']} | {s['tp']} | {s['fp']} | {s['hold']} | {pct(s['precision'])} |")
    out += ["", "## 4. 오탐 원인", "", "| 원인 | 뜻 | 개수 |", "| --- | --- | --- |"]
    for r, n in e["fp_reasons"].get("all", {}).items():
        out.append(f"| `{r}` | {e['fp_reason_desc'].get(r, '')} | {n} |")
    out += ["", "## 5. 아직 못 낸 지표", "",
            "- 2인 독립 라벨 일치도(Cohen's κ): 라벨러 B 라벨이 없음",
            "- 회고 검증, Vanir 비교: 3주차 범위",
            ]
    if e["unlabeled"]:
        out.append(f"- 라벨 없는 후보 {len(e['unlabeled'])}개")
    return "\n".join(out) + "\n"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--candidates", default="examples/output/candidates.json")
    ap.add_argument("--labels", default="examples/output/labels.json")
    ap.add_argument("--inventory", default="dataset/cve_inventory.json")
    ap.add_argument("--out", default="examples/output/evaluation")
    a = ap.parse_args()
    cands = json.loads(Path(a.candidates).read_text(encoding="utf-8"))
    labels = json.loads(Path(a.labels).read_text(encoding="utf-8"))
    inv = json.loads(Path(a.inventory).read_text(encoding="utf-8")) if Path(a.inventory).exists() else None
    e = evaluate(cands, labels, inv)
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "evaluation.json").write_text(json.dumps(e, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    (out / "evaluation.md").write_text(to_markdown(e), encoding="utf-8")
    s = e["accuracy"]["track_A_B"]
    print(f"[eval] Track A+B Precision {pct(s['precision'])} (tp {s['tp']}, fp {s['fp']}, hold {s['hold']}) -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
