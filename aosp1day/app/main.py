"""앱 진입점.

- 인자 없이 실행: 로컬 서버(127.0.0.1, 빈 포트)를 띄우고 브라우저로 연다. 이 창(콘솔)을 닫으면 종료.
- 인자가 있으면: aosp1day CLI 로 동작 (앱이 스캔 단계를 하위 프로세스로 부를 때, exe 하나로 처리).
"""

from __future__ import annotations

import os
import sys
import threading
import webbrowser


def run_app(port: int = 0, open_browser: bool = True) -> int:
    from aosp1day.app import runtime
    from aosp1day.web import server

    os.chdir(runtime.data_root())          # 규칙·패턴·원본 소스는 상대 경로로 읽는다
    server.enable_app()
    httpd = server.make_server("127.0.0.1", port)
    url = f"http://127.0.0.1:{httpd.server_address[1]}/#/scan"
    sys.stdout.reconfigure(line_buffering=True)   # type: ignore[union-attr]
    print("=" * 60)
    print(" 먼잘귀 AOSP 1-Day Scanner")
    print(f" {url}")
    print(" 브라우저가 열리지 않으면 위 주소를 여세요. 이 창을 닫으면 앱이 종료됩니다.")
    print(f" 스캔 결과 저장 위치: {runtime.app_dir()}")
    print("=" * 60)
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


def selftest(tree: str) -> int:
    """배포 파일 점검 (CI): 앱과 같은 경로(작업 스레드 → 하위 프로세스 CLI)로 스캔을 돌리고 후보 수를 확인한다."""
    import json
    import time
    from aosp1day.app import api, jobs, runtime

    os.chdir(runtime.data_root())
    job = jobs.start(str(api.check_root(tree)), [r["cve"] for r in api.rules()], reach=True, llm=False)
    while jobs.get(job.id).state == "running":
        time.sleep(0.5)
    res = api.result(job.id) or {}
    rows = res.get("rows", [])
    print(json.dumps({"state": job.state, "steps": [s.state for s in job.steps], "candidates": len(rows),
                      "error": job.error, "log_tail": job.log[-5:]}, ensure_ascii=False, indent=2))
    return 0 if job.state == "done" and rows else 1


def _utf8_stdio() -> None:
    """exe 는 PYTHONUTF8 을 따르지 않아 콘솔 기본 인코딩(cp1252·cp949)으로 쓰다가 '→'·'—' 등에서 멈출 수 있다.
    표준 출력을 UTF-8 로 고정한다 (앱이 하위 프로세스 출력을 UTF-8 로 읽음). 콘솔 화면은 Python 이 유니코드로 직접 쓴다."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")   # type: ignore[union-attr]
        except (AttributeError, ValueError):
            pass


def main() -> int:
    _utf8_stdio()
    if len(sys.argv) == 3 and sys.argv[1] == "app-selftest":
        return selftest(sys.argv[2])
    if len(sys.argv) > 1:
        from aosp1day.cli import main as cli_main
        return cli_main(sys.argv[1:])
    return run_app()


if __name__ == "__main__":
    import multiprocessing
    multiprocessing.freeze_support()       # scan-rules --workers 가 exe 에서도 동작하도록
    raise SystemExit(main())
