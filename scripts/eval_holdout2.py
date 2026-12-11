"""hold-out 2 (evaluation/holdout2) 결과 재계산·검증 (#73 리뷰).

1. 원본 소스 받기: source.json 의 커밋·부모 커밋에서 변경 파일을 꺼내 sources/<CVE>/before|after 에 둔다.
   (원본은 커밋하지 않음. frameworks/base 저장소가 필요: 블롭 없는 clone 이어도 됨)
2. 분류기 실행: 지금 체크아웃된 코드로 41건을 다시 분류하고 확정 정답(gt_type_final)과 비교한다.
3. 검증(--check): ground_truth.json 에 저장된 예측과 다르면 실패(종료 코드 1).
   저장된 예측 `predicted` 는 고정 코드 5cb4df5, `predicted_main_81b75a1` 는 81b75a1 의 결과다.
4. M5(--m5): 현재 코드로 패턴을 규칙으로 바꾸고 패치 전·후 차분 검증을 실행한다.
   결과는 m5_evaluation.json, 사례별 패턴·로그에 저장한다. hold-out 2는 M2 평가에
   이미 사용됐으므로 이 수치는 사전 등록 성능이 아닌 사후 일반화 점검으로 구분한다.

  # 고정 코드로 공식 값(27/41) 재현
  git worktree add ../frozen 5cb4df5
  python scripts/eval_holdout2.py --source-repo <frameworks/base> --code ../frozen --check predicted
  # #72 이전 main 으로 29/41 재현
  git worktree add ../before72 81b75a1
  python scripts/eval_holdout2.py --source-repo <frameworks/base> --code ../before72 --check predicted_main_81b75a1
  # Git 객체가 없는 환경에서 raw 미러로 원본 복원 + 현재 M5 평가
  python scripts/eval_holdout2.py \
    --source-url-base https://raw.githubusercontent.com/aosp-mirror/platform_frameworks_base \
    --m5
"""
import argparse
import contextlib
import hashlib
import io
import json
import subprocess
import sys
import urllib.parse
import urllib.request
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
H2 = ROOT / "evaluation/holdout2"
SUPPORTED = {"GUARD_ADDITION", "PRECONDITION_ADDITION", "API_REPLACEMENT"}


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def verify(case_dir: Path) -> list[str]:
    """source.json 의 SHA-256 과 다르거나 빠진 파일 (#73 2차 리뷰: 남아 있던 파일도 검사)."""
    src = json.loads((case_dir / "source.json").read_text(encoding="utf-8"))
    bad = []
    for f in src["changed_files"]:
        for side in ("before", "after"):
            if side not in f:
                continue
            out, want = case_dir / f[side], f.get(side + "_sha256")
            if not out.is_file():
                bad.append(f"{f[side]} 없음")
            elif want and _sha(out) != want:
                bad.append(f"{f[side]} 해시 불일치")
    return bad


def fetch(repo: Path, case_dir: Path) -> int:
    src = json.loads((case_dir / "source.json").read_text(encoding="utf-8"))
    n = 0
    for f in src["changed_files"]:
        for side, rev in (("before", src["parent_commit"]), ("after", src["commit"])):
            if side not in f:
                continue
            out = case_dir / f[side]
            want = f.get(side + "_sha256")
            if out.is_file():
                if not want or _sha(out) == want:
                    continue
                print(f"[holdout2] {case_dir.name}: {f[side]} 해시 불일치 -> 다시 받음", file=sys.stderr)
            r = subprocess.run(["git", "-C", str(repo), "show", f"{rev}:{f['path']}"], capture_output=True)
            if r.returncode != 0:
                raise SystemExit(f"{case_dir.name}: {rev[:12]}:{f['path']} 을 못 읽음 (git fetch 필요?)")
            if want and hashlib.sha256(r.stdout).hexdigest() != want:
                raise SystemExit(f"{case_dir.name}: {f[side]} 의 sha256 이 source.json 과 다름")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(r.stdout)
            n += 1
    return n


def raw_url(base_url: str, revision: str, path: str) -> str:
    """GitHub raw base + revision + 저장소 상대 경로를 안전하게 조합한다."""
    return "/".join((base_url.rstrip("/"), revision, urllib.parse.quote(path, safe="/")))


def fetch_url(base_url: str, case_dir: Path) -> int:
    """부분 clone 객체가 없을 때 raw 미러에서 패치 전·후 파일을 받는다.

    source.json 의 SHA-256 이 맞아야만 저장하므로 다른 revision·오류 페이지가
    결과에 섞이지 않는다.
    """
    src = json.loads((case_dir / "source.json").read_text(encoding="utf-8"))
    n = 0
    for f in src["changed_files"]:
        for side, rev in (("before", src["parent_commit"]), ("after", src["commit"])):
            if side not in f:
                continue
            out = case_dir / f[side]
            want = f.get(side + "_sha256")
            if out.is_file() and (not want or _sha(out) == want):
                continue
            url = raw_url(base_url, rev, f["path"])
            try:
                with urllib.request.urlopen(url, timeout=60) as response:  # noqa: S310 - 사용자가 지정한 미러
                    body = response.read()
            except Exception as e:  # noqa: BLE001 - CVE·경로와 함께 실패 원인을 전달
                raise SystemExit(f"{case_dir.name}: {url} 다운로드 실패: {type(e).__name__}") from e
            if want and hashlib.sha256(body).hexdigest() != want:
                raise SystemExit(f"{case_dir.name}: {f[side]} 의 sha256 이 source.json 과 다름")
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(body)
            n += 1
    return n


def m5_summary(cases: list[dict], rows: list[dict]) -> dict:
    """hold-out 1 과 같은 정의로 규칙 채택률·수정 위치 재탐지율을 계산한다."""
    tried = [r for r in rows if r["template"]]
    status = Counter(r["validation"] for r in tried)
    supported = {c["cve"] for c in cases if c["gt_type_final"] in SUPPORTED}
    passed = {r["cve"] for r in rows if r["validation"] == "PASS"}
    pass_or_warn = {r["cve"] for r in rows if r["validation"] in ("PASS", "WARN")}
    other_passed = [
        r["cve"] for r in rows
        if r["gt"] == "OTHER" and r["validation"] in ("PASS", "WARN")
    ]
    return {
        "rules_tried": len(tried),
        "status": dict(status),
        "adoption_rate": round(status["PASS"] / max(1, len(tried)), 3),
        "supported_gt": len(supported),
        "fix_site_found_pass": len(supported & passed),
        "fix_site_recall_pass": round(len(supported & passed) / max(1, len(supported)), 3),
        "fix_site_recall_pass_or_warn": round(len(supported & pass_or_warn) / max(1, len(supported)), 3),
        "other_passed_validation": other_passed,
    }


def portable_pattern(pattern: dict, cve: str) -> dict:
    """생성 환경의 절대 경로를 커밋 가능한 저장소 상대 경로로 바꾼다."""
    analysis = pattern.setdefault("analysis", {})
    analysis["sources"] = f"evaluation/holdout2/sources/{cve}"
    return pattern


def run_m5(cases: list[dict], extracted: dict[str, dict], code_revision: str) -> dict:
    """현재 M5로 패턴을 규칙으로 만들고 패치 전·후 소스에서 차분 검증한다."""
    from aosp1day.ruleengine.validator import validate_cve

    patterns = H2 / "patterns"
    logs = H2 / "logs"
    output = H2 / "output"
    patterns.mkdir(parents=True, exist_ok=True)
    logs.mkdir(parents=True, exist_ok=True)
    rows = []
    for case in cases:
        cve = case["cve"]
        pattern = portable_pattern(extracted[cve], cve)
        pattern_path = patterns / f"{cve}.json"
        pattern_path.write_text(json.dumps(pattern, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        template = str((pattern.get("analysis") or {}).get("suggested_template") or "")
        status, detail = "NO_RULE", "분류기가 템플릿 대상 유형으로 분류하지 않음"
        if template:
            try:
                result = validate_cve(
                    cve,
                    pattern_path=pattern_path,
                    sources_root=H2 / "sources" / cve,
                    output_root=output,
                )
                status, detail = result.status, result.reason
            except Exception as e:  # noqa: BLE001 - 사례별 실패도 평가 결과
                status, detail = "ERROR", f"{type(e).__name__}: {str(e)[:160]}"
        line = f"[validate-rule] {cve}: {status} {detail}".rstrip()
        (logs / f"{cve}.validate.log").write_text(line + "\n", encoding="utf-8")
        rows.append({
            "cve": cve,
            "gt": case["gt_type_final"],
            "tool": (pattern.get("vuln_pattern") or {}).get("pattern_type"),
            "template": template or None,
            "validation": status,
            "detail": detail,
        })

    holdout1 = json.loads((ROOT / "evaluation/holdout/evaluation.json").read_text(encoding="utf-8"))["validation"]
    result = {
        "schema_version": "0.1",
        "scope": "hold-out 2: 2024 ASB 41건",
        "code_revision": code_revision,
        "note": "hold-out 2는 M2 평가에 이미 사용됐으므로 M5 결과는 사후 일반화 점검이다.",
        "validation": m5_summary(cases, rows),
        "holdout1_comparison": {
            key: holdout1.get(key) for key in (
                "rules_tried", "status", "adoption_rate", "supported_gt",
                "fix_site_found_pass", "fix_site_recall_pass", "fix_site_recall_pass_or_warn",
            )
        },
        "cases": rows,
    }
    (H2 / "m5_evaluation.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return result


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-repo", help="platform/frameworks/base git 저장소 (원본이 없을 때 받기)")
    ap.add_argument("--source-url-base", help="Git 객체가 없을 때 사용할 raw 미러 base URL")
    ap.add_argument("--code", default=str(ROOT), help="분류기 코드 위치 (고정 커밋 worktree 등)")
    ap.add_argument("--check", help="이 키의 저장된 예측과 비교해 다르면 실패 (predicted | predicted_main_81b75a1)")
    ap.add_argument("--out", help="새 예측을 JSON 으로 저장")
    ap.add_argument("--m5", action="store_true", help="현재 M5 규칙 생성·차분 검증과 hold-out 1 비교 실행")
    a = ap.parse_args()

    gt = json.loads((H2 / "ground_truth.json").read_text(encoding="utf-8"))
    cases = gt["cases"]
    if a.source_repo:
        got = sum(fetch(Path(a.source_repo), H2 / "sources" / c["cve"]) for c in cases)
        print(f"[holdout2] 원본 {got}개 받음")
    if a.source_url_base:
        got = sum(fetch_url(a.source_url_base, H2 / "sources" / c["cve"]) for c in cases)
        print(f"[holdout2] raw 미러에서 원본 {got}개 받음")

    code = Path(a.code).resolve()
    sys.path.insert(0, str(code))
    from aosp1day.analysis.extractor import Extractor  # noqa: E402  (--code 의 분류기)
    head = subprocess.run(["git", "-C", str(code), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    pred, extracted, missing = {}, {}, []
    for c in cases:
        d = H2 / "sources" / c["cve"]
        bad = verify(d)
        if bad:
            missing.append(f"{c['cve']}: {', '.join(bad[:2])}")
            continue
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                out = Extractor(follow_depth=2).extract(d, cve_id=c["cve"])
            extracted[c["cve"]] = out
            pred[c["cve"]] = out["vuln_pattern"]["pattern_type"]
        except Exception as e:  # noqa: BLE001 - 사례별 실패도 결과로 남김
            pred[c["cve"]] = f"ERROR:{type(e).__name__}"
    if missing:
        print(f"[holdout2] 원본이 없거나 해시가 다른 사례 {len(missing)}건: --source-repo 로 다시 받으세요", file=sys.stderr)
        for m in missing[:5]:
            print(f"  {m}", file=sys.stderr)
        return 2

    ok = sum(pred[c["cve"]] == c["gt_type_final"] for c in cases)
    print(f"[holdout2] 코드 {head[:7]}: 분류 정확도 {ok}/{len(cases)} ({ok / len(cases):.1%})")
    for c in cases:
        if pred[c["cve"]] != c["gt_type_final"]:
            print(f"  미스 {c['cve']} 정답 {c['gt_type_final']} 예측 {pred[c['cve']]}")
    if a.out:
        Path(a.out).write_text(json.dumps({"code": head, "predicted": pred, "correct": ok}, indent=1), encoding="utf-8")

    if a.check:
        diff = [(c["cve"], c.get(a.check), pred[c["cve"]]) for c in cases if c.get(a.check) != pred[c["cve"]]]
        if diff:
            print(f"[holdout2] 실패: 저장된 {a.check} 와 {len(diff)}건 다름", file=sys.stderr)
            for cve, old, new in diff:
                print(f"  {cve} 저장 {old} 실행 {new}", file=sys.stderr)
            return 1
        print(f"[holdout2] 저장된 {a.check} 와 41건 모두 일치")
    if a.m5:
        m5 = run_m5(cases, extracted, head)
        print(json.dumps({k: v for k, v in m5.items() if k != "cases"}, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
