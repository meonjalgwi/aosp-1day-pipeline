"""verify-avd run: plan -> (Windows) run.ps1 실행 -> judge -> 후보 파일에 filters.avd 기록.

데스크톱 앱(aosp1day app)의 "에뮬레이터 확인" 단계가 이 명령을 부른다. 앱은 사용자 PC 에서 돌고 결과도
사용자 PC 의 앱 폴더에만 쓰므로 위치를 그대로 쓴다 (앱의 L5 원칙과 같음).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter
from pathlib import Path

from .bundle import write_bundle
from .judge import judge, merge_into_candidates, read_logcat
from .plan import build_plan


def _run_logged(cmd: list[str], work: Path, timeout_s: int) -> int:
    """출력은 파이프가 아니라 파일로 받는다. run.ps1 이 띄우는 adb 서버·에뮬레이터가 핸들을 물려받으면
    파이프가 닫히지 않아 끝을 못 알아채기 때문 (프로세스 종료로 판단)."""
    import time
    log = work / "out" / "run-console.txt"
    log.parent.mkdir(parents=True, exist_ok=True)
    flags = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
    with open(log, "wb") as fh:
        proc = subprocess.Popen(cmd, cwd=str(work), stdout=fh, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                close_fds=True, **flags)
    pos, t0 = 0, time.time()

    def drain() -> None:
        nonlocal pos
        try:
            with open(log, "rb") as f:
                f.seek(pos)
                chunk = f.read()
                pos += len(chunk)
        except OSError:
            return
        for raw in chunk.decode("utf-8", "replace").splitlines():
            line = raw.rstrip()
            if line and not line.startswith("*"):
                print(f"[avd] {line}", flush=True)

    while proc.poll() is None:
        drain()
        if time.time() - t0 > timeout_s:
            proc.kill()
            print("[avd] 시간 초과", flush=True)
            return 1
        time.sleep(2)
    drain()
    return proc.returncode


def run(candidates_path: Path, aosp_root: Path, work: Path, out_path: Path | None = None,
        api: str = "37", image_kind: str = "aosp_atd", timeout_s: int = 3 * 3600,
        service_overrides: dict[str, str] | None = None) -> int:
    doc = json.loads(Path(candidates_path).read_text(encoding="utf-8"))
    cands = doc["candidates"] if isinstance(doc, dict) else doc
    probes, skipped = build_plan(cands, Path(aosp_root), service_overrides)
    meta = {"candidates": str(candidates_path), "aosp_root": str(aosp_root)}
    summary: dict = {"targets": len(probes), "skipped": len(skipped), "ran": False}
    write_bundle(Path(work), probes, skipped, meta, api=api, image_kind=image_kind)
    print(f"[avd] 대상 {len(probes)}건, 지원 밖 {len(skipped)}건 -> {work}", flush=True)
    rc = 0
    if not probes:
        print("[avd] 확인할 후보가 없음 (타입 없는 Parcelable 읽기 후보만 지원)", flush=True)
    elif os.name != "nt":
        print(f"[avd] Windows 가 아니라 실행하지 않음. 묶음 폴더의 run.bat 을 Windows PC 에서 실행: {work}", flush=True)
    else:
        cmd = ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(Path(work) / "run.ps1")]
        print("[avd] 에뮬레이터 실행 (처음에는 설치 때문에 30분~1시간)", flush=True)
        rc = _run_logged(cmd, Path(work), timeout_s)
        logcat = Path(work) / "out" / "logcat.txt"
        if logcat.is_file():
            summary["ran"] = True
            plan = json.loads((Path(work) / "probes.json").read_text(encoding="utf-8"))
            verdicts, jmeta = judge(plan, read_logcat(logcat))
            (Path(work) / "avd_results.json").write_text(
                json.dumps({"meta": jmeta, "verdicts": [v.to_dict() for v in verdicts]}, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
            merge_into_candidates(cands, verdicts)
            summary.update(counts=dict(Counter(v.verdict for v in verdicts)), device=jmeta.get("device", ""))
            print(f"[avd] 판정 {summary['counts']}", flush=True)
            rc = 0
        else:
            print("[avd] logcat 이 없음: 에뮬레이터 실행 실패 (묶음 폴더 out\\run.log 확인)", flush=True)
            rc = rc or 1
    if isinstance(doc, dict):
        doc.setdefault("meta", {})["avd"] = dict(summary, work=str(work))
    dst = Path(out_path or candidates_path)
    dst.write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return rc


if __name__ == "__main__":  # pragma: no cover
    sys.exit(run(Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3])))
