"""hold-out 2 (evaluation/holdout2) 결과 재계산·검증 (#73 리뷰).

1. 원본 소스 받기: source.json 의 커밋·부모 커밋에서 변경 파일을 꺼내 sources/<CVE>/before|after 에 둔다.
   (원본은 커밋하지 않음. frameworks/base 저장소가 필요: 블롭 없는 clone 이어도 됨)
2. 분류기 실행: 지금 체크아웃된 코드로 41건을 다시 분류하고 확정 정답(gt_type_final)과 비교한다.
3. 검증(--check): ground_truth.json 에 저장된 예측과 다르면 실패(종료 코드 1).
   저장된 예측 `predicted` 는 고정 코드 5cb4df5, `predicted_main_81b75a1` 는 81b75a1 의 결과다.

  # 고정 코드로 공식 값(27/41) 재현
  git worktree add ../frozen 5cb4df5
  python scripts/eval_holdout2.py --source-repo <frameworks/base> --code ../frozen --check predicted
  # #72 이전 main 으로 29/41 재현
  git worktree add ../before72 81b75a1
  python scripts/eval_holdout2.py --source-repo <frameworks/base> --code ../before72 --check predicted_main_81b75a1
"""
import argparse
import contextlib
import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
H2 = ROOT / "evaluation/holdout2"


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


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-repo", help="platform/frameworks/base git 저장소 (원본이 없을 때 받기)")
    ap.add_argument("--code", default=str(ROOT), help="분류기 코드 위치 (고정 커밋 worktree 등)")
    ap.add_argument("--check", help="이 키의 저장된 예측과 비교해 다르면 실패 (predicted | predicted_main_81b75a1)")
    ap.add_argument("--out", help="새 예측을 JSON 으로 저장")
    a = ap.parse_args()

    gt = json.loads((H2 / "ground_truth.json").read_text(encoding="utf-8"))
    cases = gt["cases"]
    if a.source_repo:
        got = sum(fetch(Path(a.source_repo), H2 / "sources" / c["cve"]) for c in cases)
        print(f"[holdout2] 원본 {got}개 받음")

    code = Path(a.code).resolve()
    sys.path.insert(0, str(code))
    from aosp1day.analysis.extractor import Extractor  # noqa: E402  (--code 의 분류기)
    head = subprocess.run(["git", "-C", str(code), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()

    pred, missing = {}, []
    for c in cases:
        d = H2 / "sources" / c["cve"]
        bad = verify(d)
        if bad:
            missing.append(f"{c['cve']}: {', '.join(bad[:2])}")
            continue
        try:
            with contextlib.redirect_stdout(io.StringIO()):
                out = Extractor(follow_depth=2).extract(d, cve_id=c["cve"])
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
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
