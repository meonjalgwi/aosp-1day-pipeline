"""CLI 진입점 (F-1004).

대시보드 없이도 단계별로 실행할 수 있어야 한다:
    aosp1day collect   CVE-2024-xxxx --source <commit_url>
    aosp1day analyze   CVE-2024-xxxx
    aosp1day binder-path CVE-2024-xxxx
    aosp1day root-cause  CVE-2024-xxxx
    aosp1day pattern   CVE-2024-xxxx
    aosp1day scan      CVE-2024-xxxx
    aosp1day prioritize CVE-2024-xxxx --top-n 20
    aosp1day harness   CVE-2024-xxxx
    aosp1day verify    CVE-2024-xxxx
    aosp1day report    CVE-2024-xxxx [--public]
    aosp1day eval      _ --baselines baselines/          # 여러 CVE 평가 (cve_id 자리는 무시)
    aosp1day run       CVE-2024-xxxx [--start pattern]   # 전체 또는 특정 단계부터
    aosp1day dashboard [--port 8501]                     # M10 Streamlit 대시보드
    aosp1day extract   CVE-2024-xxxx [--sources sources/<CVE>] [--out patterns/<CVE>.json]
                                                         # M2 추출기: 패치 전·후 소스 -> 수정 패턴
"""

from __future__ import annotations

import argparse

from .config import Config
from .pipeline import Pipeline
from .stages import PIPELINE, STANDALONE


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aosp1day", description="AOSP 1-Day 패치 기반 분석 파이프라인")
    parser.add_argument("--config", default="config.yaml", help="설정 파일 경로")
    sub = parser.add_subparsers(dest="command", required=True)

    # 단계별 서브커맨드 (M1~M9, M11)
    for stage_cls in (*PIPELINE, *STANDALONE):
        sp = sub.add_parser(stage_cls.name, help=f"{stage_cls.module} 실행")
        sp.add_argument("cve_id")
        _add_stage_args(stage_cls.name, sp)

    # 전체 실행
    run = sub.add_parser("run", help="M1~M9 전체 실행")
    run.add_argument("cve_id")
    run.add_argument("--start", help="이 단계부터 재실행")
    run.add_argument("--source", help="CVE ID 대신 커밋 URL/해시")

    # M2 추출기 (패치 전·후 소스만 있으면 단독 실행)
    ext = sub.add_parser("extract", help="M2 패치 전·후 소스에서 수정 패턴 추출 -> patterns/<CVE>.json")
    ext.add_argument("cve_id")
    ext.add_argument("--sources", help="before/after 디렉터리가 있는 폴더 (기본: sources/<CVE>)")
    ext.add_argument("--out", help="출력 파일 (기본: patterns/<CVE>.json)")
    ext.add_argument("--commit", default="", help="패치 커밋 해시. 비면 sources/<CVE>/source.json")
    ext.add_argument("--parent", default="", help="부모 커밋 해시. 비면 sources/<CVE>/source.json")
    ext.add_argument("--repo", default="", help="저장소. 비면 sources/<CVE>/source.json")
    ext.add_argument("--inventory", help="support_status 를 읽을 CVE 인벤토리 (기본: dataset/cve_inventory.json)")
    ext.add_argument("--follow-depth", type=int, default=2, help="헬퍼 메서드를 따라갈 깊이")
    ext.add_argument("--decl-root", action="append", default=[],
                     help="오버로드 선언을 찾을 추가 소스 루트 (예: aosp/frameworks/base). 여러 번 지정 가능")

    # 대시보드 (Streamlit)
    dash = sub.add_parser("dashboard", help="M10 Web Dashboard (Streamlit) 실행")
    dash.add_argument("--port", type=int, default=8501)

    return parser


def _add_stage_args(name: str, sp: argparse.ArgumentParser) -> None:
    if name == "collect":
        sp.add_argument("--source", help="커밋 URL/해시 (없으면 cve_id로 조회)")
        sp.add_argument("--force", action="store_true", help="캐시 무시하고 다시 수집")
    if name == "analyze":
        sp.add_argument("--baseline", help="정답 데이터 baselines/<CVE>.json (F-204 비교)")
    if name == "harness":
        sp.add_argument("--tests", help="수동 TestCase 파일 (기본: baselines/<CVE>.tests.json)")
    if name == "eval":
        sp.add_argument("--baselines", default="baselines", help="정답 데이터 디렉터리")
    if name == "prioritize":
        sp.add_argument("--top-n", type=int, default=20)
    if name == "report":
        sp.add_argument("--public", action="store_true", help="공개용 마스킹 버전")


def _params(args: argparse.Namespace) -> dict:
    keys = ("source", "force", "baseline", "baselines", "tests", "top_n", "public", "target")
    return {k: getattr(args, k) for k in keys if getattr(args, k, None) is not None}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    config = Config.load(args.config)
    pipeline = Pipeline(config)

    if args.command == "dashboard":
        import subprocess
        import sys
        from pathlib import Path
        app = Path(__file__).parent / "dashboard" / "app.py"
        return subprocess.call([sys.executable, "-m", "streamlit", "run", str(app), "--server.port", str(args.port)])

    if args.command == "extract":
        from .analysis import extract_to_file
        out = extract_to_file(args.sources or f"sources/{args.cve_id}", args.out or f"patterns/{args.cve_id}.json",
                              cve_id=args.cve_id, commit=args.commit, parent=args.parent, repository=args.repo,
                              inventory=args.inventory,
                              follow_depth=args.follow_depth, decl_roots=args.decl_root)
        print(f"[extract] {args.cve_id} -> {out}")
        return 0

    if args.command == "run":
        run = pipeline.run_all(args.cve_id, start=args.start, params=_params(args))
        for r in run.results:
            print(f"  [{r.stage}] ok={r.ok} {r.message}")
        print(f"[run] {args.cve_id}: ok={run.ok} ({len(run.results)} stages)")
        return 0 if run.ok else 1

    result = pipeline.run_stage(args.command, args.cve_id, params=_params(args))
    print(f"[{result.stage}] ok={result.ok} {result.message} -> {[str(p) for p in result.artifacts]}")
    return 0 if result.ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
