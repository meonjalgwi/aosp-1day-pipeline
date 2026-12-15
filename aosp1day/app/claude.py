"""사용자 PC 의 Claude Code CLI 연결 상태.

앱은 Claude 계정이나 키를 직접 다루지 않는다. 사용자가 자기 PC 에서 Claude Code 에 로그인해 두면
rank-candidates 가 `claude -p` 로 그 계정을 쓴다 (llm.ClaudeCliClient). 앱이 하는 일은
설치 여부 확인, 연결 시험, 로그인 창(터미널) 열기뿐이다.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

from aosp1day.llm import NO_TOOLS, find_claude

INSTALL_URL = "https://docs.claude.com/en/docs/claude-code/setup"
TEST_TIMEOUT = 90


def find() -> str | None:
    return find_claude()


def status() -> dict:
    exe = find()
    return {"installed": bool(exe), "path": exe or "", "install_url": INSTALL_URL}


def _no_window() -> dict:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {}


def test() -> dict:
    """짧은 프롬프트로 실제 호출이 되는지 확인 (로그인 여부 포함). 후보 코드는 보내지 않는다."""
    exe = find()
    if not exe:
        return {"ok": False, "reason": "not_installed", "message": "claude CLI 를 찾지 못했습니다."}
    try:
        # 프롬프트는 표준 입력으로 (Windows 의 claude.cmd 에 따옴표 인자를 넘기지 않도록. llm.ClaudeCliClient 와 같은 방식)
        r = subprocess.run([exe, "-p", "Follow the instruction on stdin.", "--output-format", "json", *NO_TOOLS],
                           input='Reply with exactly this JSON object and nothing else: {"ok": true}',
                           capture_output=True, text=True, encoding="utf-8", timeout=TEST_TIMEOUT, **_no_window())
    except subprocess.TimeoutExpired:
        return {"ok": False, "reason": "timeout", "message": f"{TEST_TIMEOUT}초 안에 응답이 없습니다."}
    except OSError as e:
        return {"ok": False, "reason": "error", "message": str(e)[:300]}
    if r.returncode != 0:
        text = (r.stderr or r.stdout or "").strip()
        reason = "login" if any(w in text.lower() for w in ("login", "log in", "auth", "api key")) else "error"
        return {"ok": False, "reason": reason, "message": text[:300]}
    try:
        outer = json.loads(r.stdout)
        if isinstance(outer, dict) and outer.get("is_error"):
            return {"ok": False, "reason": "login", "message": str(outer.get("result", ""))[:300]}
    except json.JSONDecodeError:
        pass
    return {"ok": True, "reason": "", "message": "연결됨"}


def open_login() -> dict:
    """새 터미널 창에서 `claude` 를 실행한다. 사용자가 그 창에서 로그인(/login)하고 닫는다."""
    exe = find()
    if not exe:
        return {"ok": False, "message": "claude CLI 를 찾지 못했습니다.", "install_url": INSTALL_URL}
    try:
        if os.name == "nt":
            subprocess.Popen(["cmd", "/c", "start", "Claude Code login", "cmd", "/k", exe],
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        elif sys.platform == "darwin":
            subprocess.Popen(["osascript", "-e", f'tell application "Terminal" to do script "{exe}"'])
        else:
            term = shutil.which("x-terminal-emulator") or shutil.which("gnome-terminal") or shutil.which("xterm")
            if not term:
                return {"ok": False, "message": "터미널을 찾지 못했습니다. 터미널에서 직접 claude 를 실행해 로그인하세요."}
            subprocess.Popen([term, "-e", exe])
    except OSError as e:
        return {"ok": False, "message": str(e)[:300]}
    return {"ok": True, "message": "터미널 창에서 로그인한 뒤 창을 닫고 '연결 시험'을 눌러 주세요."}
