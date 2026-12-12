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
    aosp1day web [--port 8600]                           # M10 웹 대시보드 (HTML/CSS + JSON API)
    aosp1day extract   CVE-2024-xxxx [--sources sources/<CVE>] [--out patterns/<CVE>.json]
                                                         # M2 추출기: 패치 전·후 소스 -> 수정 패턴
"""

from __future__ import annotations

import argparse
import sys

from .config import Config
from .pipeline import Pipeline
from .stages import PIPELINE, STANDALONE


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="aosp1day", description="AOSP 1-Day 패치 기반 분석 파이프라인")
    parser.add_argument("--config", default="config.yaml", help="설정 파일 경로")
    sub = parser.add_subparsers(dest="command", required=True)

    # 단계별 서브커맨드 (M1~M9, M11)
    for stage_cls in (*PIPELINE, *STANDALONE):
        sp = sub.add_parser(stage_cls.name, help=f"{stage_cls.module} (설계 뼈대, 미구현 - stages/__init__.py 참고)")
        sp.add_argument("cve_id")
        _add_stage_args(stage_cls.name, sp)

    # 전체 실행
    run = sub.add_parser("run", help="M1~M9 전체 실행 (설계 뼈대, 미구현 - 실제 순서는 docs/run-guide.md)")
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

    # M5 규칙 생성·차분 검증 (M1~M4 미완성 상태에서도 독립 실행)
    check = sub.add_parser(
        "validate-rule",
        help="M2 패턴과 before/after 소스로 M5 규칙 생성·차분 검증",
    )
    check.add_argument("cve_id")
    check.add_argument("--pattern", help="패턴 JSON (기본: patterns/<CVE>.json)")
    check.add_argument("--sources", help="source.json이 있는 폴더 (기본: sources/<CVE>)")
    check.add_argument("--output-root", help="산출물 루트 (기본: config.output_root)")
    check.add_argument(
        "--max-other-hits",
        type=int,
        help="패치 후 다른 위치 탐지가 이 값을 넘으면 WARN. 생략 시 건수만 기록",
    )
    check.add_argument("--decl-root", action="append", default=[],
                       help="오버로드·상속 판단에 쓸 추가 소스 루트 (예: aosp/frameworks/base)")

    # M6 제한 경로 스캔 (PASS 규칙만)
    sc = sub.add_parser("scan-rules", help="M5 차분 검증을 통과한 규칙으로 AOSP 제한 경로 스캔 -> candidates.json")
    sc.add_argument("cve_ids", nargs="*", help="CVE 목록 (생략 시 dataset/cve_inventory.json 의 READY 전부)")
    sc.add_argument("--aosp-root", help="frameworks/base 루트 (기본: config.aosp_root)")
    sc.add_argument("--output-root", help="산출물 루트 (기본: config.output_root)")
    sc.add_argument("--out", help="후보 파일 (기본: <output-root>/candidates.json)")
    sc.add_argument("--max-other-hits", type=int, default=0, help="차분 검증 WARN 기준 (기본 0: 엄격)")
    sc.add_argument("--allow-warn", action="store_true", help="WARN 규칙도 스캔에 사용")
    sc.add_argument("--workers", type=int, default=1, help="병렬 프로세스 수")
    sc.add_argument("--max-tree-hits", type=int, default=50,
                    help="스캔 범위 노이즈 예산: 한 규칙의 스캔 경로 안 후보가 이보다 많으면 NOISY_TREE 로 제외 (기본 50, -1 이면 끔)")
    sc.add_argument("--allow-noisy", action="store_true", help="노이즈 예산을 넘은 규칙의 후보도 남김 (rules 에 noisy 표시)")
    sc.add_argument("--allow-revision-mismatch", action="store_true",
                    help="고정 revision 이 아니거나 로컬 수정이 있어도 스캔 (예비 결과. revision_matches=false 로 기록)")

    # M3 도달성 필터 (scan-rules 결과에 덧붙임)
    rc = sub.add_parser("reach", help="M3 후보에서 호출자를 거슬러 올라가 Binder 진입점·권한 검사 확인 -> candidates.json 갱신")
    rc.add_argument("--candidates", help="입력 후보 파일 (기본: <output-root>/candidates.json)")
    rc.add_argument("--aosp-root", help="frameworks/base 루트 (기본: config.aosp_root)")
    rc.add_argument("--output-root", help="산출물 루트 (기본: config.output_root)")
    rc.add_argument("--out", help="출력 파일 (기본: 입력 파일 덮어쓰기)")
    rc.add_argument("--drop", action="store_true",
                    help="(실험적) none(진입점 없음)·guarded(모든 길에 필요한 Guard) 후보 제거. 기본은 주석만 추가")
    rc.add_argument("--max-depth", type=int, default=8)
    rc.add_argument("--time-budget", type=float, default=40.0, help="후보 1건당 탐색 시간 상한(초)")

    # 논리 필터 (M3 뒤): 근거 있는 경우만 제외 (중복·진입점 없음·모든 경로 보호·낡은 규칙·시스템 전용 진입점)
    lf = sub.add_parser("filter-candidates", help="M3 결과에 논리 필터 적용 (filters.logic 기록, --drop 이면 제외)")
    lf.add_argument("--candidates", required=True, help="reach 를 거친 후보 파일")
    lf.add_argument("--aosp-root", required=True, help="frameworks/base 루트 (core/res/AndroidManifest.xml 포함 권장)")
    lf.add_argument("--out", required=True)
    lf.add_argument("--drop", action="store_true", help="제외 사유가 있는 후보를 결과에서 뺌 (기본은 표시만)")

    # M8 자동 동적 확인 (AVD): 계획·시험 앱 묶음 생성 / logcat 판정
    va = sub.add_parser("verify-avd", help="M8 AVD 동적 확인: plan(후보 -> 시험 앱·PC 실행 묶음) / judge(logcat -> 판정)")
    vsub = va.add_subparsers(dest="avd_cmd", required=True)
    vp = vsub.add_parser("plan", help="타입 없는 Parcelable 읽기 후보 -> probes.json + 시험 앱 + run.bat (저장소 밖 폴더에)")
    vp.add_argument("--candidates", required=True)
    vp.add_argument("--aosp-root", required=True)
    vp.add_argument("--out", required=True, help="묶음 폴더 (후보 위치가 들어가므로 저장소 밖, L5)")
    vp.add_argument("--only", action="append", default=[], help="이 후보 id 만 (여러 번 가능)")
    vp.add_argument("--service", action="append", default=[], help="서비스 이름 지정: IFoo=name (여러 번 가능)")
    vp.add_argument("--api", default="37", help="에뮬레이터 Android API (기본 37 = Android 17)")
    vp.add_argument("--image-kind", default="aosp_atd", help="시스템 이미지 종류 (기본 aosp_atd: 화면 부담 적음)")
    vr = vsub.add_parser("run", help="plan + (Windows 면) 에뮬레이터 실행 + judge + 후보 파일에 filters.avd 기록 (앱 단계)")
    vr.add_argument("--candidates", required=True)
    vr.add_argument("--aosp-root", required=True)
    vr.add_argument("--work", required=True, help="묶음·로그 폴더")
    vr.add_argument("--out", help="후보 출력 (기본: --candidates 에 덮어씀)")
    vr.add_argument("--service", action="append", default=[])
    vr.add_argument("--api", default="37")
    vr.add_argument("--image-kind", default="aosp_atd")
    vj = vsub.add_parser("judge", help="PC 에서 가져온 logcat -> 판정 (미리 정한 기준, docs/avd-verify.md)")
    vj.add_argument("--plan", required=True, help="plan 이 만든 probes.json")
    vj.add_argument("--logcat", required=True)
    vj.add_argument("--out", required=True, help="판정 결과 JSON")
    vj.add_argument("--candidates", help="있으면 filters.avd 를 기록한 후보 파일을 --candidates-out 에 씀")
    vj.add_argument("--candidates-out")

    # M7 후보 우선순위 (규칙 점수 + LLM 질문 분해)
    rk = sub.add_parser("rank-candidates", help="M7 후보 우선순위: 도달성 점수 + LLM(claude CLI) 질문 분해 -> ranked_candidates.json")
    rk.add_argument("--candidates", help="후보 파일 (기본: <output-root>/candidates.json)")
    rk.add_argument("--aosp-root", help="frameworks/base 루트 (기본: config.aosp_root)")
    rk.add_argument("--reach", help="scripts/eval_reach.py 결과 (후보에 reachability 가 없을 때)")
    rk.add_argument("--patterns", default="patterns")
    rk.add_argument("--provider", help="config.llm.provider 덮어쓰기: claude-cli | manual | none")
    rk.add_argument("--model", help="config.llm.model 덮어쓰기 (예: sonnet, haiku)")
    rk.add_argument("--labels", help="라벨 파일 (평가용. 프롬프트에는 넣지 않음)")
    rk.add_argument("--output-root", help="산출물 루트 (기본: config.output_root)")
    rk.add_argument("--out", help="출력 (기본: <output-root>/ranked_candidates.json)")
    rk.add_argument("--limit", type=int, default=0, help="앞에서 N건만 (시험용)")
    rk.add_argument("--prompt-version", choices=("v1", "v2"), default="v2",
                    help="M7 프롬프트 (v2 기본: 클래스 선언·Binder 진입점·경로별 검사·진입점 코드 추가, v1: 이전 결과 재현)")
    rk.add_argument("--send-to-llm", action="store_true",
                    help="후보 위치·코드를 외부 LLM(claude-cli)로 보내는 데 동의. 없으면 규칙 점수만 (manual 은 로컬 파일만 씀)")
    rk.add_argument("--include-private", action="store_true",
                    help="--labels 에서 tp·hold 인 후보도 LLM 에 보냄 (기본: 보내지 않음, L5)")
    rk.add_argument("--allow-revision-mismatch", action="store_true",
                    help="후보·AOSP 소스·도달성 결과의 revision 이 달라도 진행 (메서드를 이름으로 다시 찾음)")

    # M9 후보 보고서
    rp = sub.add_parser("report-candidates", help="M9 candidates.json(+라벨·도달성) -> report.md / report.json")
    rp.add_argument("--candidates", help="후보 파일 (기본: <output-root>/candidates.json)")
    rp.add_argument("--labels", help="라벨 파일 (기본: 후보 파일과 같은 폴더의 labels.json)")
    rp.add_argument("--reach", help="scripts/eval_reach.py 결과 (후보에 reachability 가 없을 때)")
    rp.add_argument("--patterns", default="patterns", help="원래 CVE 패턴 폴더 (근거 표시용)")
    rp.add_argument("--output-root", help="산출물 루트 (기본: config.output_root)")
    rp.add_argument("--out-dir", help="보고서 폴더 (기본: <output-root>/report)")
    rp.add_argument("--public", action="store_true", help="공개용: fp 외 후보의 위치·코드 비공개 (L5)")
    rp.add_argument("--allow-revision-mismatch", action="store_true",
                    help="후보와 도달성 결과의 AOSP revision 이 달라도 보고서 생성 (보고서에 주의 표시)")

    # 대시보드 (Streamlit)
    dash = sub.add_parser("dashboard", help="M10 Web Dashboard (Streamlit) 실행")
    dash.add_argument("--port", type=int, default=8501)

    # 웹 대시보드 (HTML/CSS 프론트 + JSON API, 표준 라이브러리 서버)
    web = sub.add_parser("web", help="M10 웹 대시보드 (HTML/CSS + JSON API) 실행")
    web.add_argument("--port", type=int, default=8600)
    web.add_argument("--host", default="127.0.0.1")

    # 데스크톱 앱 "내 코드 검사" (웹 대시보드 + 사용자 폴더 스캔)
    app = sub.add_parser("app", help="M10 앱: 내 frameworks/base 폴더를 검증된 규칙으로 스캔 (로컬 전용)")
    app.add_argument("--port", type=int, default=0, help="0 이면 빈 포트")
    app.add_argument("--no-browser", action="store_true")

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

    if args.command == "web":
        from .web.server import serve
        serve(args.host, args.port)
        return 0

    if args.command == "app":
        from .app.main import run_app
        return run_app(args.port, open_browser=not args.no_browser)

    if args.command == "dashboard":
        import subprocess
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


    if args.command == "validate-rule":
        from pathlib import Path
        from .analysis import extract_to_file
        from .ruleengine import validate_cve

        sources = Path(args.sources or f"sources/{args.cve_id}")
        output_root = Path(args.output_root) if args.output_root else config.output_root
        pattern = Path(args.pattern or f"patterns/{args.cve_id}.json")
        if not pattern.is_file():
            # READY 소스만 있으면 C가 B의 커밋을 기다리지 않고 로컬 패턴을 만들 수 있다.
            pattern = output_root / args.cve_id / "extracted_pattern.json"
            extract_to_file(
                sources,
                pattern,
                cve_id=args.cve_id,
            )
        try:
            result = validate_cve(
                args.cve_id,
                pattern_path=pattern,
                sources_root=sources,
                output_root=output_root,
                max_other_hits=args.max_other_hits,
                decl_roots=args.decl_root,
            )
        except ValueError as error:
            if str(error).startswith("SOURCE_HASH_MISMATCH:"):
                print(str(error), file=sys.stderr)
                print(
                    "입력 소스의 SHA-256이 source.json과 다릅니다. "
                    "`python sources/verify_sources.py`로 확인하고, "
                    "Windows 줄바꿈 문제라면 sources/README.md의 복구 방법을 참고하세요.",
                    file=sys.stderr,
                )
                return 2
            raise
        print(
            f"[validate-rule] {args.cve_id}: {result.status} {result.reason} "
            f"before_target={result.before.target_hits} "
            f"after_target={result.after.target_hits} "
            f"after_other={result.after.other_hits}"
        )
        return 0 if result.status in {"PASS", "WARN"} else 1

    if args.command == "verify-avd":
        import json as _json
        from pathlib import Path
        if args.avd_cmd == "run":
            from .verify.runner import run as _avd_run
            return _avd_run(Path(args.candidates), Path(args.aosp_root), Path(args.work),
                            Path(args.out) if args.out else None, api=args.api, image_kind=args.image_kind,
                            service_overrides=dict(x.split("=", 1) for x in args.service))
        if args.avd_cmd == "plan":
            from .verify.bundle import write_bundle
            from .verify.plan import build_plan
            doc = _json.loads(Path(args.candidates).read_text(encoding="utf-8"))
            cands = doc["candidates"] if isinstance(doc, dict) else doc
            if args.only:
                cands = [c for c in cands if c.get("id") in set(args.only)]
            overrides = dict(x.split("=", 1) for x in args.service)
            probes, skipped = build_plan(cands, Path(args.aosp_root), overrides)
            out = write_bundle(Path(args.out), probes, skipped,
                               {"candidates": str(args.candidates), "aosp_root": str(args.aosp_root)},
                               api=args.api, image_kind=args.image_kind)
            print(f"[verify-avd] probes {len(probes)}, skipped {len(skipped)} -> {out} (run.bat 을 PC 에서 실행)")
            for p in probes:
                if p.warnings:
                    print(f"  {p.id} 경고: " + " / ".join(p.warnings))
            return 0
        from .verify.judge import judge as _judge, merge_into_candidates, read_logcat
        plan = _json.loads(Path(args.plan).read_text(encoding="utf-8"))
        verdicts, meta = _judge(plan, read_logcat(Path(args.logcat)))
        Path(args.out).write_text(_json.dumps({"meta": meta, "verdicts": [v.to_dict() for v in verdicts]},
                                              ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        from collections import Counter
        print(f"[verify-avd] {dict(Counter(v.verdict for v in verdicts))} -> {args.out}")
        if args.candidates:
            doc = _json.loads(Path(args.candidates).read_text(encoding="utf-8"))
            cands = doc["candidates"] if isinstance(doc, dict) else doc
            n = merge_into_candidates(cands, verdicts)
            dst = Path(args.candidates_out or args.candidates)
            dst.write_text(_json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
            print(f"[verify-avd] filters.avd {n}건 기록 -> {dst}")
        return 0

    if args.command == "filter-candidates":
        import json as _json
        from pathlib import Path
        from .filter import apply as _apply_filter
        doc = _json.loads(Path(args.candidates).read_text(encoding="utf-8"))
        cands = doc["candidates"] if isinstance(doc, dict) else doc
        kept, stats = _apply_filter(cands, Path(args.aosp_root), drop=args.drop)
        if isinstance(doc, dict):
            doc["candidates"] = kept
            doc.setdefault("meta", {})["logic_filter"] = dict(stats, drop=args.drop)
        else:
            doc = kept
        Path(args.out).write_text(_json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[filter] {stats} -> {args.out}")
        return 0

    if args.command == "reach":
        import json as _json
        from pathlib import Path
        from .analysis.reach import ReachAnalyzer, annotate
        aosp_root = Path(args.aosp_root) if args.aosp_root else config.aosp_root
        output_root = Path(args.output_root) if args.output_root else config.output_root
        src = Path(args.candidates) if args.candidates else output_root / "candidates.json"
        if not aosp_root.is_dir() or not src.is_file():
            print(f"입력이 없습니다: aosp_root={aosp_root} candidates={src}", file=sys.stderr)
            return 2
        doc = _json.loads(src.read_text(encoding="utf-8"))
        cands = doc["candidates"] if isinstance(doc, dict) else doc
        globs = sorted({g for t in ("perm_guard", "api_guard", "api_usage", "default")
                        for g in config.scan.paths_for(t)})
        ra = ReachAnalyzer(aosp_root, scan_globs=globs, aidl_globs=config.scan.aidl_paths,
                           max_depth=args.max_depth, time_budget=args.time_budget)
        if args.drop:
            print("[reach] 주의: --drop 은 실험적입니다. 제어 흐름·인자 연결은 근사 판정이라 미탐이 생길 수 있습니다.",
                  file=sys.stderr)
        kept, stats = annotate(cands, ra, drop=args.drop, log=print)
        if isinstance(doc, dict):
            doc["candidates"] = kept
            doc.setdefault("meta", {})["reach"] = dict(stats, drop=args.drop)
        else:
            doc = kept
        out = Path(args.out) if args.out else src
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(_json.dumps(doc, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[reach] {stats} -> {out}")
        return 0

    if args.command == "rank-candidates":
        import json as _json
        from dataclasses import replace
        from pathlib import Path
        from . import prioritize
        output_root = Path(args.output_root) if args.output_root else config.output_root
        src = Path(args.candidates) if args.candidates else output_root / "candidates.json"
        aosp_root = Path(args.aosp_root) if args.aosp_root else config.aosp_root
        if not src.is_file() or not aosp_root.is_dir():
            print(f"입력이 없습니다: candidates={src} aosp_root={aosp_root}", file=sys.stderr)
            return 2
        cand_doc = _json.loads(src.read_text(encoding="utf-8"))
        cands = cand_doc["candidates"]
        if args.limit:
            cands = cands[:args.limit]
        reach_doc = _json.loads(Path(args.reach).read_text(encoding="utf-8")) if args.reach else None
        rc = prioritize.revision_check(cand_doc, aosp_root, reach_doc)
        if not rc["match"]:
            msg = {k: v[:12] for k, v in rc.items() if k != "match" and v}
            if not args.allow_revision_mismatch:
                print(f"[rank] 중단: revision 이 다릅니다 {msg}. 그래도 진행하려면 --allow-revision-mismatch", file=sys.stderr)
                return 2
            print(f"[rank] 주의: revision 불일치로 진행 {msg}", file=sys.stderr)
        llm_cfg = config.llm
        if args.provider:
            llm_cfg = replace(llm_cfg, provider="" if args.provider == "none" else args.provider)
        if args.model:
            llm_cfg = replace(llm_cfg, model=args.model)
        if llm_cfg.provider and llm_cfg.provider != "manual" and not args.send_to_llm:
            print(f"[rank] provider={llm_cfg.provider} 는 외부 전송입니다. --send-to-llm 이 없어 규칙 점수만 씁니다.",
                  file=sys.stderr)
            llm_cfg = replace(llm_cfg, provider="")
        labels_doc = _json.loads(Path(args.labels).read_text(encoding="utf-8")) \
            if args.labels and Path(args.labels).is_file() else None
        private = set() if args.include_private else {
            k for k, v in (labels_doc or {}).get("labels", {}).items() if v.get("label") in ("tp", "hold")}
        if llm_cfg.provider and llm_cfg.provider != "manual":
            print(prioritize.SEND_NOTICE.format(n=sum(c["id"] not in private for c in cands), provider=llm_cfg.provider,
                                                skipped=sum(c["id"] in private for c in cands)), file=sys.stderr)
        client = prioritize.make_client(llm_cfg, output_root / "llm")
        reach = {r["id"]: r for r in reach_doc["rows"]} if reach_doc and "rows" in reach_doc else {}
        ranked = prioritize.rank(cands, root=aosp_root, client=client, patterns_dir=Path(args.patterns),
                                 reach_rows=reach, log=print, skip_llm_ids=private,
                                 follow_name=args.allow_revision_mismatch, prompt_version=args.prompt_version)
        ranked["revision_check"] = rc
        ranked["private_skipped"] = sorted(private & {c["id"] for c in cands})
        ranked["provider"] = llm_cfg.provider or "none"
        if labels_doc:
            ranked["evaluation"] = prioritize.evaluate(ranked, labels_doc)
            print(f"[rank] 평가: {ranked['evaluation']}")
        out = Path(args.out) if args.out else output_root / "ranked_candidates.json"
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(_json.dumps(ranked, ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"[rank] LLM 응답 {ranked['llm_used']}/{len(cands)}건, 실패 {len(ranked['llm_errors'])}건 -> {out}")
        for e in ranked["llm_errors"][:3]:
            print(f"[rank] 실패 예: {e}", file=sys.stderr)
        return 0

    if args.command == "report-candidates":
        from pathlib import Path
        from . import reporting
        output_root = Path(args.output_root) if args.output_root else config.output_root
        src = Path(args.candidates) if args.candidates else output_root / "candidates.json"
        doc = reporting.load_json(src)
        if doc is None:
            print(f"후보 파일이 없습니다: {src}", file=sys.stderr)
            return 2
        reach_doc = reporting.load_json(args.reach)
        rc = reporting.revision_check(doc, reach_doc)
        if not rc["match"] and not args.allow_revision_mismatch:
            print(f"[report] 중단: 후보({rc['candidates'][:12]})와 도달성 결과({rc['reach'][:12]})의 AOSP revision 이 "
                  f"다릅니다. 그래도 만들려면 --allow-revision-mismatch", file=sys.stderr)
            return 2
        rep = reporting.build(doc, labels_doc=reporting.load_json(args.labels or src.parent / "labels.json"),
                              reach_doc=reach_doc, patterns_dir=Path(args.patterns), public=args.public)
        for p in reporting.write(rep, Path(args.out_dir) if args.out_dir else output_root / "report"):
            print(f"[report] {p}")
        return 0

    if args.command == "scan-rules":
        import json as _json
        from pathlib import Path
        from .ruleengine import scanner

        inv_path = Path("dataset/cve_inventory.json")
        inventory = {}
        if inv_path.is_file():
            for c in _json.loads(inv_path.read_text(encoding="utf-8")).get("cases", []):
                inventory[c["patch"]["cve"]] = c["patch"]
        cves = args.cve_ids or [c for c, p in inventory.items() if p.get("support_status") == "READY"]
        aosp_root = Path(args.aosp_root) if args.aosp_root else config.aosp_root
        if not aosp_root.is_dir():
            print(f"AOSP 소스가 없습니다: {aosp_root}. scripts/fetch_aosp_target.sh 로 받거나 --aosp-root 를 주세요.",
                  file=sys.stderr)
            return 2
        if not args.allow_revision_mismatch:
            from .snapshot import SnapshotError, verify_aosp_snapshot
            try:   # #53 결정: 고정 revision 불일치·dirty tree 면 중단 (#60 리뷰 1)
                verify_aosp_snapshot(aosp_root, config.scan.aosp_revision)
            except SnapshotError as e:
                print(f"[scan-rules] 중단: {e}\n예비 결과가 필요하면 --allow-revision-mismatch", file=sys.stderr)
                return 2
        output_root = Path(args.output_root) if args.output_root else config.output_root
        result = scanner.scan(
            cves, aosp_root=aosp_root, paths_for=config.scan.paths_for,
            expected_revision=config.scan.aosp_revision, patterns_dir=Path("patterns"),
            sources_dir=Path("sources"), output_root=output_root, max_other_hits=args.max_other_hits,
            allow_warn=args.allow_warn, workers=args.workers, inventory=inventory or None,
            max_tree_hits=None if args.max_tree_hits < 0 else args.max_tree_hits, allow_noisy=args.allow_noisy,
        )
        out = scanner.write(result, Path(args.out) if args.out else output_root / scanner.ScanResult.ARTIFACT)
        scanner.write_per_cve(result, output_root)   # CVE 별 candidates.json (대시보드·M7 입력)
        if not result.revision_matches:
            print(f"[scan-rules] 주의: 스캔한 revision({result.aosp_revision[:12] or '알 수 없음'})이 "
                  f"고정 revision({config.scan.aosp_revision[:12]})과 다릅니다.", file=sys.stderr)
        for r in result.rules:
            print(f"[scan-rules] {r['cve']} {r['template_id']}: 파일 {r['files_parsed']}/{r['files_in_scope']} 파싱, "
                  f"후보 {r['candidates']}건")
        for e in result.excluded:
            print(f"[scan-rules] {e['cve']} 제외: {e['reason']} {e['detail']}")
        print(f"[scan-rules] 후보 {len(result.candidates)}건 -> {out}")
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
