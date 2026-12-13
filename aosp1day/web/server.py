"""M10 웹 대시보드 서버 — 표준 라이브러리만 사용 (추가 패키지 없음).

    aosp1day web [--port 8600] [--host 127.0.0.1]

GET /                                  → static/index.html
GET /static/<file>                     → static/ 안의 파일 (글꼴은 dashboard/static 의 Pretendard 재사용)
GET /api/meta                          → CVE 목록·상태 수·스캔 기준
GET /api/cve/<CVE>/<page>              → page = overview | patterns | rules | candidates
GET /api/report[?cve=<CVE>]            → 평가 결과·사유·공개용 보고서
GET /api/report/file/<name>[?cve=<CVE>]→ 보고서 내려받기 (공개용 또는 선택한 CVE 의 report.*)

요청마다 파일을 다시 읽는다 (캐시 없음). 쓰기 기능은 없다.
"""

from __future__ import annotations

import json
import mimetypes
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from aosp1day.web import api

STATIC = Path(__file__).resolve().parent / "static"
FONTS = Path(__file__).resolve().parents[1] / "dashboard" / "static"   # Pretendard woff2 + OFL.txt
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
PAGES = {"overview": api.overview, "patterns": api.patterns, "rules": api.rules, "candidates": api.candidates}


def _safe_file(base: Path, rel: str) -> Path | None:
    path = (base / rel).resolve()
    try:
        path.relative_to(base.resolve())
    except ValueError:
        return None
    return path if path.is_file() else None


def route(path: str, query: dict[str, list[str]]) -> tuple[int, str, bytes, dict[str, str]]:
    """(status, content-type, body, extra headers). 서버 없이 테스트할 수 있게 분리."""
    def js(obj: object, status: int = 200) -> tuple[int, str, bytes, dict[str, str]]:
        return status, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode("utf-8"), {}

    cve = (query.get("cve") or [None])[0]
    if cve is not None and not CVE_RE.match(cve):
        return js({"error": "bad cve"}, 400)
    try:
        if path == "/api/meta":
            return js(api.meta())
        m = re.fullmatch(r"/api/cve/(CVE-\d{4}-\d{4,})/(\w+)", path)
        if m:
            fn = PAGES.get(m.group(2))
            if fn is None:
                return js({"error": "unknown page"}, 404)
            return js(fn(m.group(1)))
        if path == "/api/report":
            return js(api.report(cve))
        m = re.fullmatch(r"/api/report/file/([\w.\-]+)", path)
        if m:
            name, body, mime = api.report_file(m.group(1), cve)
            return 200, mime + "; charset=utf-8", body, {"Content-Disposition": f'attachment; filename="{name}"'}
    except api.NotFound:
        return js({"error": "not found"}, 404)
    if path in ("/", "/index.html"):
        return 200, "text/html; charset=utf-8", (STATIC / "index.html").read_bytes(), {}
    if path.startswith("/static/fonts/"):
        f = _safe_file(FONTS, path[len("/static/fonts/"):])
    elif path.startswith("/static/"):
        f = _safe_file(STATIC, path[len("/static/"):])
    else:
        f = None
    if f is None:
        return js({"error": "not found"}, 404)
    ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
    if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
        ctype += "; charset=utf-8"
    return 200, ctype, f.read_bytes(), {}


class Handler(BaseHTTPRequestHandler):
    server_version = "aosp1day-web"

    def do_GET(self) -> None:  # noqa: N802
        url = urlparse(self.path)
        status, ctype, body, headers = route(unquote(url.path), parse_qs(url.query))
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in headers.items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt: str, *args: object) -> None:
        if not str(args[1] if len(args) > 1 else "").startswith("2"):
            super().log_message(fmt, *args)


def serve(host: str = "127.0.0.1", port: int = 8600) -> None:
    httpd = ThreadingHTTPServer((host, port), Handler)
    print(f"[web] http://{host}:{port}  (Ctrl+C 로 종료)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
