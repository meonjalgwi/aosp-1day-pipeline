"""M10 웹 대시보드 서버 — 표준 라이브러리만 사용 (추가 패키지 없음).

    aosp1day web [--port 8600] [--host 127.0.0.1]

GET /                                  → static/index.html
GET /static/<file>                     → static/ 안의 파일 (글꼴은 dashboard/static 의 Pretendard 재사용)
GET /api/meta                          → CVE 목록·상태 수·스캔 기준
GET /api/cve/<CVE>/<page>              → page = overview | patterns | rules | candidates
GET /api/report[?cve=<CVE>]            → 평가 결과·사유·공개용 보고서
GET /api/report/file/<name>[?cve=<CVE>]→ 보고서 내려받기 (공개용 또는 선택한 CVE 의 report.*)

요청마다 파일을 다시 읽는다 (캐시 없음). 쓰기 기능은 없다.

앱 모드 (aosp1day app, enable_app()): /api/app/* (app/api.py) 를 더 연결한다. 이 API 는 사용자 PC 의 폴더를
스캔하고 결과에 원래 코드가 들어 있으므로, 실행할 때마다 새로 만든 토큰(X-App-Token)과 Host 헤더
(127.0.0.1/localhost) 를 확인한다. 다른 웹사이트가 이 로컬 서버로 요청을 보내 스캔을 돌리거나 결과를 읽지 못하게.
"""

from __future__ import annotations

import hmac
import json
import mimetypes
import re
import secrets
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

from aosp1day.web import api

STATIC = Path(__file__).resolve().parent / "static"
FONTS = Path(__file__).resolve().parents[1] / "dashboard" / "static"   # Pretendard woff2 + OFL.txt
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")
PAGES = {"overview": api.overview, "patterns": api.patterns, "rules": api.rules, "candidates": api.candidates}
APP: dict | None = None     # 앱 모드면 {"token": ..., "port": ...}
JOB_RE = r"(\d{8}-\d{6}-[0-9a-f]{6})"


def enable_app(token: str | None = None) -> str:
    """앱 모드를 켜고 토큰을 돌려준다 (index.html 에 넣어 프론트가 헤더로 보낸다)."""
    global APP
    APP = {"token": token or secrets.token_urlsafe(24)}
    return APP["token"]


def _index_html() -> bytes:
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    if APP:
        inject = (f'<script>window.AOSP1DAY_APP={json.dumps({"token": APP["token"]})};</script>'
                  '<script src="/static/app.js"></script><script src="/static/scan.js"></script>')
        html = html.replace('<script src="/static/app.js"></script>', inject)
    return html.encode("utf-8")


def app_route(method: str, path: str, query: dict[str, list[str]], body: bytes,
              headers: dict[str, str]) -> tuple[int, str, bytes, dict[str, str]]:
    """/api/app/* — 앱 모드에서만. 토큰이 맞아야 한다."""
    from aosp1day.app import api as app_api, claude as app_claude, jobs as app_jobs

    def js(obj: object, status: int = 200) -> tuple[int, str, bytes, dict[str, str]]:
        return status, "application/json; charset=utf-8", json.dumps(obj, ensure_ascii=False).encode("utf-8"), {}

    if APP is None:
        return js({"error": "not found"}, 404)
    if not hmac.compare_digest(headers.get("x-app-token", ""), APP["token"]):
        return js({"error": "forbidden"}, 403)
    try:
        payload = json.loads(body or b"{}") if method == "POST" else {}
    except (json.JSONDecodeError, UnicodeDecodeError):
        return js({"error": "bad json"}, 400)
    if not isinstance(payload, dict):
        return js({"error": "body must be an object"}, 400)
    try:
        if method == "GET":
            if path == "/api/app/state":
                return js(app_api.state())
            m = re.fullmatch(r"/api/app/job/" + JOB_RE, path)
            if m:
                r = app_api.job_state(m.group(1))
                return js(r) if r else js({"error": "not found"}, 404)
            m = re.fullmatch(r"/api/app/scan/" + JOB_RE + r"/result", path)
            if m:
                r = app_api.result(m.group(1))
                return js(r) if r else js({"error": "not found"}, 404)
            m = re.fullmatch(r"/api/app/scan/" + JOB_RE + r"/candidate/(\d{1,6})", path)
            if m:
                r = app_api.candidate(m.group(1), int(m.group(2)))
                return js(r) if r else js({"error": "not found"}, 404)
            m = re.fullmatch(r"/api/app/scan/" + JOB_RE + r"/export", path)
            if m:
                r = app_api.export(m.group(1))
                if not r:
                    return js({"error": "not found"}, 404)
                return 200, "application/json; charset=utf-8", r[1], {
                    "Content-Disposition": f'attachment; filename="{r[0]}"'}
        if method == "POST":
            if path == "/api/app/settings":
                return js(app_api.save_settings(payload))
            if path == "/api/app/claude/test":
                return js(app_claude.test())
            if path == "/api/app/claude/login":
                return js(app_claude.open_login())
            if path == "/api/app/pick-folder":
                return js(app_api.pick_folder())
            if path == "/api/app/scan":
                return js(app_api.start_scan(payload))
            m = re.fullmatch(r"/api/app/job/" + JOB_RE + r"/cancel", path)
            if m:
                return js({"ok": app_jobs.cancel(m.group(1))})
    except app_api.BadRequest as e:
        return js({"error": str(e)}, 400)
    return js({"error": "not found"}, 404)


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
        return 200, "text/html; charset=utf-8", _index_html(), {}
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


LOCAL_HOSTS = ("127.0.0.1", "localhost")
MAX_BODY = 64 * 1024


class Handler(BaseHTTPRequestHandler):
    server_version = "aosp1day-web"

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").rsplit(":", 1)[0].strip("[]")
        return host in LOCAL_HOSTS

    def _handle(self, method: str) -> None:
        url = urlparse(self.path)
        path = unquote(url.path)
        if APP is not None and not self._host_ok():      # DNS rebinding 방지 (앱 모드)
            self._send(403, "text/plain; charset=utf-8", b"forbidden", {})
            return
        if path.startswith("/api/app/"):
            length = int(self.headers.get("Content-Length") or 0)
            if length > MAX_BODY:
                self._send(413, "text/plain; charset=utf-8", b"too large", {})
                return
            body = self.rfile.read(length) if length else b""
            hdrs = {k.lower(): v for k, v in self.headers.items()}
            self._send(*app_route(method, path, parse_qs(url.query), body, hdrs))
            return
        if method != "GET":
            self._send(405, "text/plain; charset=utf-8", b"method not allowed", {})
            return
        self._send(*route(path, parse_qs(url.query)))

    def do_GET(self) -> None:  # noqa: N802
        self._handle("GET")

    def do_POST(self) -> None:  # noqa: N802
        self._handle("POST")

    def _send(self, status: int, ctype: str, body: bytes, headers: dict[str, str]) -> None:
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


def make_server(host: str = "127.0.0.1", port: int = 8600) -> ThreadingHTTPServer:
    return ThreadingHTTPServer((host, port), Handler)


def serve(host: str = "127.0.0.1", port: int = 8600) -> None:
    httpd = make_server(host, port)
    print(f"[web] http://{host}:{port}  (Ctrl+C 로 종료)")
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
