"""Vanir 베이스라인 비교 (evaluation/vanir, docs/limitations.md L7) 집계 생성.

읽는 것 (모두 저장소 루트 기준, 쓰지 않음):
  - output/vanir/sigs/<OSV ID>.json        OSV API 응답 원본 (대표 CVE 5건)
  - output/vanir/sigs_list/<OSV ID>.json   위 응답을 [obj] 로만 감싼 Vanir 입력 (--vulnerability_file_name)
  - output/vanir/<실행>_cmd.txt · _console.log · _time.txt(B·B2) 와 Vanir 보고서 json
      실행: A(exact_path_match) · B(all_files, 작업 폴더) · B2(all_files, 우리 도구 범위 복사본)
            · C_before / C_after(대조군, sources/<CVE>/before|after)
  - output/vanir/scope_ours/               B2 대상 복사본 (패턴별 파일 수만 셈)
  - aosp/frameworks/base                   대상 리비전·sparse 목록·.java 개수
  - --vanir-dir 의 Vanir clone             커밋·Bazel 버전
  - 우리 도구 숫자: examples/output/<CVE>/candidates.json(rule.*), examples/output/candidates.json,
    evaluation/baseline/result.json(summary·rules[].after_reach), examples/output/report/report_public.json(summary)

만드는 것:
  - evaluation/vanir/result.json  집계만 (커밋용). 우리 도구 후보의 위치·ID 는 넣지 않음 (L5).
    절대 경로는 $REPO · $VANIR 로 바꿔 적음.

실행 (저장소 루트에서):
  python scripts/eval_vanir.py                       # Vanir clone 이 ~/vanir 일 때
  python scripts/eval_vanir.py --vanir-dir <clone>

주의: output/vanir/ 는 커밋하지 않는다 (Vanir 원본 보고서, L5). 그래서 이 스크립트는
Vanir 를 직접 실행해 output/vanir/ 를 가진 사람만 다시 돌릴 수 있다. 실행 방법은 evaluation/vanir/README.md.
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OV_REL = "output/vanir"

CVES = ["CVE-2023-40094", "CVE-2023-40105", "CVE-2023-40109", "CVE-2023-40111", "CVE-2024-0037"]
OSV = {"CVE-2023-40094": "ASB-A-288896339", "CVE-2023-40105": "ASB-A-289549315",
       "CVE-2023-40109": "ASB-A-291299076", "CVE-2023-40111": "ASB-A-272024837",
       "CVE-2024-0037": "ASB-A-292104015"}
# A·C 는 시간 파일(<실행>_time.txt)을 남기지 않았다. 실행 당시 셸 출력 값을 그대로 기록한다.
RECORDED_ELAPSED_S = {"A": 10, "C_before": 14, "C_after": 9}
ROLES = {
    "A": "원래 패치 위치(시그니처 대상 파일 경로 그대로)",
    "B": "작업 폴더 전체(core/java + services) — 우리 도구 범위를 포함하는 더 넓은 범위, 참고",
    "B2": "7724개 = 우리 규칙 5개의 스캔 범위를 모두 포함 (perm_guard·api_guard 규칙은 그 안의 3833개, "
          "api_usage 규칙은 7724개) — 주 비교",
    "C_before": "대조군: sources/<CVE>/before/*.java (패치 전)",
    "C_after": "대조군: sources/<CVE>/after/*.java (패치 후)",
}


def _run(*args, cwd=None) -> str:
    return subprocess.run(args, cwd=cwd, capture_output=True, text=True, check=True).stdout.strip()


def _sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _load(p: Path):
    return json.loads(p.read_text(encoding="utf-8"))


def signatures(ov: Path) -> list[dict]:
    out = []
    for cve in CVES:
        oid = OSV[cve]
        orig, lst = ov / "sigs" / f"{oid}.json", ov / "sigs_list" / f"{oid}.json"
        d, wrapped = _load(orig), _load(lst)
        if not (isinstance(wrapped, list) and len(wrapped) == 1 and wrapped[0] == d):
            raise SystemExit(f"{lst}: [원본] 형태가 아님")
        sigs = [s for a in d["affected"] for s in a["ecosystem_specific"]["vanir_signatures"]]
        out.append({
            "cve": cve, "osv_id": oid, "aliases": d.get("aliases"), "modified": d.get("modified"),
            "affected_versions": sorted({v for a in d["affected"] for v in a.get("versions", [])}),
            "signatures": len(sigs),
            "signatures_line": sum(s["signature_type"] == "Line" for s in sigs),
            "signatures_function": sum(s["signature_type"] == "Function" for s in sigs),
            "signatures_deprecated": sum(bool(s.get("deprecated")) for s in sigs),
            "signature_field": "affected[].ecosystem_specific.vanir_signatures",
            "target_files": sorted({s["target"]["file"] for s in sigs}),
            "sha256_osv_original": _sha(orig), "file_osv_original": f"{OV_REL}/sigs/{oid}.json",
            "sha256_list_wrapped": _sha(lst), "file_list_wrapped": f"{OV_REL}/sigs_list/{oid}.json",
        })
    return out


def reproduction(ov: Path, aosp: Path, vanir: Path, sigs: list[dict]) -> dict:
    py = re.search(r"non-supported Python version \(([\d.]+)\)", (ov / "B_console.log").read_text())
    fetch = (ROOT / "scripts/fetch_aosp_target.sh").read_text(encoding="utf-8").splitlines()
    in_commit = _run("git", "-C", str(aosp), "ls-tree", "-r", "--name-only", "HEAD").splitlines()
    in_tree = [p for p in aosp.rglob("*.java") if ".git" not in p.relative_to(aosp).parts]
    return {
        "vanir": {
            "repo": "https://github.com/google/vanir",
            "commit": _run("git", "rev-parse", "HEAD", cwd=vanir),
            "bazel_version": _run("bazel", "--version", cwd=vanir),
            "bazel_version_source": "$VANIR/.bazeliskrc USE_BAZEL_VERSION, Bazelisk v1.31.0",
            "python": py.group(1) if py else None,
            "binary": "$VANIR/bazel-bin/detector_runner",
        },
        "target": {
            "repo": "platform/frameworks/base",
            "revision": _run("git", "-C", str(aosp), "rev-parse", "HEAD"),
            "sparse_checkout": {
                "script": "scripts/fetch_aosp_target.sh",
                "script_line": next(l for l in fetch if l.startswith("SPARSE_DIRS=")),
                "mode": "cone",
                "working_tree_list": _run("git", "-C", str(aosp), "sparse-checkout", "list").splitlines(),
            },
            "java_files_in_commit": sum(f.endswith(".java") for f in in_commit),
            "java_files_in_working_tree": len(in_tree),
        },
        "signatures": sigs,
        "signature_input_note": "OSV API(api.osv.dev/v1/vulns/<ID>) 응답(객체 1개)을 그대로 저장하고, "
                                "Vanir 가 기대하는 리스트 형식으로 [obj] 로만 감쌈. 버전 항목을 고르지 않음",
    }


def run_info(ov: Path, key: str, prefix: str, target: str, strategy: str,
             sigs: list[dict], portable) -> dict:
    rep = _load(ov / f"{prefix}.json")
    con = (ov / f"{key}_console.log").read_text()
    scanned = re.search(r"^Scanned (\d+) source files \(skipped (\d+)", con, re.M)
    per_cve = {c: {"missing_patch_entries": 0, "matched_signatures": 0} for c in CVES}
    for m in rep["missing_patches"]:
        for c in m["CVE"]:
            per_cve[c]["missing_patch_entries"] += 1
            per_cve[c]["matched_signatures"] += len(m["details"])
    tfile = ov / f"{key}_time.txt"
    if tfile.is_file():
        t = tfile.read_text()
        timing = {"elapsed_s": int(re.search(r"elapsed=(\d+)s", t).group(1)),
                  "start": re.search(r"start (.+)", t).group(1), "end": re.search(r"end (.+)", t).group(1),
                  "source": f"{OV_REL}/{key}_time.txt"}
    else:
        timing = {"elapsed_s": RECORDED_ELAPSED_S[key],
                  "source": "실행 당시 셸 출력 (시간 파일 없음). 파일 mtime(*_cmd.txt → 보고서 json)으로 교차 확인"}
    target_abs = ROOT / target
    return {
        "target_selection_strategy": strategy,
        "scanner": "package_scanner Android platform/frameworks/base",
        "target_dir": target,
        "command": portable((ov / f"{key}_cmd.txt").read_text().strip().lstrip("$ ")),
        "command_file": f"{OV_REL}/{key}_cmd.txt",
        "scanned_files": int(scanned.group(1)), "skipped_files": int(scanned.group(2)),
        "timing": timing,
        "covered_cves": rep["covered_cves"],
        "covered_cves_only_the_5": sorted(rep["covered_cves"]) == sorted(CVES),
        "missing_patches_total": len(rep["missing_patches"]),
        "missing_patches_by_cve": per_cve,
        "parse_warnings": {"syntax_error_files": con.count("Syntax errors encountered"),
                           "line_chunk_no_hash": con.count("has no hash")},
        "signature_target_files_absent_in_target": sorted(
            {f for s in sigs for f in s["target_files"] if not (target_abs / f).is_file()}),
        "report_files": [f"{OV_REL}/{prefix}.json", f"{OV_REL}/{prefix}.html"],
        "role": ROLES[key],
    }


def b2_scope(ov: Path) -> dict:
    files = sorted(p.relative_to(ov / "scope_ours").as_posix() for p in (ov / "scope_ours").rglob("*.java"))
    return {
        "method": "aosp1day/ruleengine/scanner.py scan_files 와 같게: Path.glob(패턴) + is_file() + _TEST_DIR 제외",
        "test_dir_regex": r"(^|/)(tests?|testing|mock\w*)/",
        "patterns": {
            "services/*/java/com/android/server/**/*.java": sum(f.startswith("services/") for f in files),
            "core/java/android/**/*.java": sum(f.startswith("core/java/android/") for f in files),
        },
        "total": len(files),
        "copy_verified": "원본과 cmp 불일치 0, aosp/ 작업 폴더 변경 0",
        "relation_to_our_rules": "7724개 = 우리 규칙 5개의 스캔 범위를 모두 포함. perm_guard·api_guard 규칙(4건)은 "
                                 "그 안의 services 3833개, api_usage 규칙(CVE-2023-40109)은 7724개 전체",
    }


def our_tool() -> dict:
    base = _load(ROOT / "evaluation/baseline/result.json")
    rep = _load(ROOT / "examples/output/report/report_public.json")["summary"]
    comb = _load(ROOT / "examples/output/candidates.json")
    after_reach = {row.get("cve"): row.get("after_reach") for row in base["rules"]}
    by_cve = {}
    for c in CVES:
        r = _load(ROOT / f"examples/output/{c}/candidates.json")["rule"]
        by_cve[c] = {"template_id": r["template_id"], "scan_paths": r["scan_paths"],
                     "files_in_scope": r["files_in_scope"], "candidates": r["candidates"],
                     "after_reach": after_reach.get(c)}
    return {
        "revision": comb["aosp_revision"],
        "scan_candidates": {"value": len(comb["candidates"]),
                            "source": "examples/output/candidates.json candidates (길이); "
                                      "evaluation/baseline/result.json summary.scan_candidates"},
        "scan_candidates_check": base["summary"]["scan_candidates"],
        "after_reach": {"value": base["summary"]["after_reach"],
                        "source": "evaluation/baseline/result.json summary.after_reach; "
                                  "examples/output/report/report_public.json summary.after_reach_filter"},
        "after_reach_check": rep["after_reach_filter"],
        "by_cve": by_cve,
        "by_cve_source": "examples/output/<CVE>/candidates.json rule.{template_id,scan_paths,files_in_scope,candidates}; "
                         "evaluation/baseline/result.json rules[].after_reach",
        "labels": {"value": rep["labels"], "source": "examples/output/report/report_public.json summary.labels",
                   "note": "라벨은 report_public.json 기준이며, #98 에뮬레이터 동적 확인 결과가 반영됐는지는 확인하지 않음"},
    }


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--vanir-dir", default=str(Path("~/vanir").expanduser()), help="Vanir clone (기본 ~/vanir)")
    ap.add_argument("--aosp-root", default=str(ROOT / "aosp/frameworks/base"))
    ap.add_argument("--out", default=str(ROOT / "evaluation/vanir/result.json"), help="집계만 (커밋용)")
    a = ap.parse_args()
    ov, aosp, vanir = ROOT / OV_REL, Path(a.aosp_root).resolve(), Path(a.vanir_dir).expanduser().resolve()
    for p, what in [(ov, "output/vanir (Vanir 실행 결과)"), (aosp, "--aosp-root"), (vanir, "--vanir-dir")]:
        if not p.is_dir():
            print(f"[eval_vanir] {what} 없음: {p}", file=sys.stderr)
            return 1

    def portable(cmd: str) -> str:
        return cmd.replace(str(ROOT), "$REPO").replace(str(vanir), "$VANIR")

    sigs = signatures(ov)
    runs = {k: run_info(ov, k, prefix, target, strategy, sigs, portable) for k, prefix, target, strategy in [
        ("A", "A_exact_path_match", "aosp/frameworks/base", "exact_path_match"),
        ("B", "B_all_files", "aosp/frameworks/base", "all_files"),
        ("B2", "B2_all_files", f"{OV_REL}/scope_ours", "all_files"),
        ("C_before", "C_before", f"{OV_REL}/ctrl_before", "exact_path_match"),
        ("C_after", "C_after", f"{OV_REL}/ctrl_after", "exact_path_match"),
    ]}
    doc = {
        "schema_version": "0.1",
        "purpose": "docs/limitations.md L7 — Vanir 베이스라인 비교 (대표 CVE 5건, android17@008444ab)",
        "l5": "우리 도구 후보의 위치·ID·코드·호출 경로는 넣지 않음. 시그니처 대상 파일은 대표 CVE 원래 패치 위치(공개 OSV 정보)",
        "reproduction": reproduction(ov, aosp, vanir, sigs),
        "runs": runs,
        "b2_scope": b2_scope(ov),
        "our_tool": our_tool(),
        "not_comparable": {
            "candidate_labeling_53": {
                "value": int(re.search(r"규칙 기반 스캔이 생성한 후보: \*\*(\d+)건\*\*", (
                    ROOT / "evaluation/candidate-labeling/README.md").read_text(encoding="utf-8")).group(1)),
                "source": "evaluation/candidate-labeling/README.md (1. 평가 스냅샷)",
                "note": "대표 5건 범위가 아님: 대표 35 + 확장 18, PR #78 반영 전 스냅샷. 이 비교에 쓰지 않음",
            }
        },
    }
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[eval_vanir] {out.relative_to(ROOT) if out.is_relative_to(ROOT) else out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
