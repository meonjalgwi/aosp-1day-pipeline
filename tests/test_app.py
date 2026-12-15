"""M10 앱 "내 코드 검사" (aosp1day/app, web/server.py 앱 모드).

- 토큰·Host 확인, 앱 모드가 아닐 때 /api/app 차단
- 폴더·규칙·동의 검사
- 패치 전 원본 소스(sources/<CVE>/before)로 만든 트리를 실제로 스캔 → 후보·상세·내보내기
- 가짜 claude CLI 로 LLM 우선순위 경로 (POSIX)
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import stat
import sys
import time
from pathlib import Path

import pytest

from aosp1day.app import api as app_api
from aosp1day.app import jobs, runtime
from aosp1day.web import server

REPO = Path(__file__).resolve().parents[1]
HAS_TS = importlib.util.find_spec("tree_sitter") is not None and importlib.util.find_spec("tree_sitter_java") is not None


@pytest.fixture()
def app(tmp_path, monkeypatch):
    monkeypatch.setenv("AOSP1DAY_APP_DIR", str(tmp_path / "appdata"))
    monkeypatch.chdir(runtime.data_root())
    token = server.enable_app("test-token")
    yield token
    server.APP = None


def call(method, path, body=None, token="test-token"):
    raw = json.dumps(body).encode() if body is not None else b""
    status, _, out, headers = server.app_route(method, path, {}, raw, {"x-app-token": token} if token else {})
    try:
        return status, json.loads(out), headers
    except json.JSONDecodeError:
        return status, out, headers


@pytest.fixture()
def tree(tmp_path):
    """패치 전 파일들을 frameworks/base 구조로 모은 트리 (각 CVE 규칙이 잡아야 하는 코드)."""
    root = tmp_path / "frameworks_base"
    for before in sorted((REPO / "sources").glob("CVE-*/before")):
        shutil.copytree(before, root, dirs_exist_ok=True)
    return root


def wait(job_id, timeout=240):
    t0 = time.time()
    while jobs.get(job_id).state == "running":
        assert time.time() - t0 < timeout, "scan timeout"
        time.sleep(0.3)
    return jobs.get(job_id)


def test_app_routes_need_app_mode():
    server.APP = None
    status, body, _ = call("GET", "/api/app/state")
    assert status == 404


def test_token_required(app):
    assert call("GET", "/api/app/state", token="")[0] == 403
    assert call("GET", "/api/app/state", token="wrong")[0] == 403
    assert call("GET", "/api/app/state")[0] == 200


def test_index_injects_scan_only_in_app_mode(app):
    html = server.route("/", {})[2].decode()
    assert "/static/scan.js" in html and "test-token" in html
    server.APP = None
    html = server.route("/", {})[2].decode()
    assert "scan.js" not in html and "AOSP1DAY_APP" not in html


def test_state_and_settings(app):
    status, st, _ = call("GET", "/api/app/state")
    assert status == 200 and st["app"] is True
    assert st["settings"]["llm_consent"] is None          # 첫 실행: 아직 묻지 않음
    cves = [r["cve"] for r in st["rules"]]
    assert cves and all((REPO / "patterns" / f"{c}.json").is_file() for c in cves)
    assert call("POST", "/api/app/settings", {"llm_consent": "yes"})[0] == 400
    status, s, _ = call("POST", "/api/app/settings", {"llm_consent": False})
    assert status == 200 and s["llm_consent"] is False


def test_scan_input_checks(app, tmp_path, tree):
    assert call("POST", "/api/app/scan", {"root": str(tmp_path / "nope")})[0] == 400
    (tmp_path / "plain").mkdir()
    assert call("POST", "/api/app/scan", {"root": str(tmp_path / "plain")})[0] == 400   # frameworks/base 아님
    assert call("POST", "/api/app/scan", {"root": str(tree), "cves": ["CVE-1999-0001"]})[0] == 400
    status, body, _ = call("POST", "/api/app/scan", {"root": str(tree), "llm": True})
    assert status == 400 and "동의" in body["error"]                                      # 동의 전 LLM 금지
    assert call("POST", "/api/app/scan", "not-an-object")[0] == 400


def test_bad_job_ids(app):
    for path in ("/api/app/job/../../etc", "/api/app/scan/x/result", "/api/app/scan/20260101-000000-zzzzzz/result",
                 "/api/app/scan/20260101-000000-abcdef/candidate/0"):
        assert call("GET", path)[0] == 404


def test_context_stays_in_root(tmp_path):
    (tmp_path / "a.java").write_text("x\n" * 20)
    assert app_api._context(tmp_path, "a.java", 5)["line"] == 5
    assert app_api._context(tmp_path, "../" + tmp_path.name + "/../etc/passwd", 1) is None


@pytest.mark.skipif(not HAS_TS, reason="tree-sitter 없음 (pip install -e '.[analysis]')")
def test_scan_end_to_end(app, tree):
    status, job, _ = call("POST", "/api/app/scan", {"root": str(tree), "reach": True})
    assert status == 200
    done = wait(job["id"])
    assert done.state == "done", done.log[-10:]
    assert [(s.name, s.state) for s in done.steps] == [("scan", "done"), ("reach", "done"), ("filter", "done"),
                                                        ("rank", "done"), ("avd", "skipped")]
    status, res, _ = call("GET", f"/api/app/scan/{job['id']}/result")
    assert status == 200 and res["summary"]["provider"] == "none"
    rows = res["rows"]
    found = {r["cve_id"] for r in rows}
    # 대표 CVE 들의 패치 전 코드는 자기 규칙에 잡혀야 한다 (CVE-2025-0086 은 패턴 없음)
    assert {"CVE-2023-40105", "CVE-2023-40094", "CVE-2023-40111", "CVE-2024-0037"} <= found
    assert [r["rank"] for r in rows] == list(range(1, len(rows) + 1))
    assert all(r["reachability"] for r in rows)
    assert res["summary"]["logic_filter"] is not None and all(r["logic_drop"] in (True, False) for r in rows)
    assert all(r["avd"] is None for r in rows)
    status, d, _ = call("GET", f"/api/app/scan/{job['id']}/candidate/0")
    assert status == 200 and d["context"]["line"] == d["line"]
    assert d["file"] and "(비공개" not in json.dumps(d, ensure_ascii=False)               # 로컬 결과는 마스킹 안 함
    status, body, headers = call("GET", f"/api/app/scan/{job['id']}/export")
    assert status == 200 and "attachment" in headers["Content-Disposition"]
    assert len(body["candidates"]) == len(rows)
    hist = call("GET", "/api/app/state")[1]["history"]
    assert hist[0]["id"] == job["id"] and hist[0]["candidates"] == len(rows)
    # 결과는 앱 저장 폴더에만 (리포 output/ 에 쓰지 않음)
    assert Path(jobs.get(job["id"]).out).is_relative_to(runtime.app_dir())


FAKE_CLAUDE = """#!{python}
import json, sys
sys.stdin.read()
ans = {{"app_reachable": "yes", "check_missing": "yes", "impact": "high", "priority": 5, "reason": "fake"}}
print(json.dumps({{"type": "result", "is_error": False, "result": json.dumps(ans)}}))
"""


@pytest.mark.skipif(not HAS_TS or os.name == "nt", reason="tree-sitter 없음 또는 Windows (가짜 CLI 는 POSIX 스크립트)")
def test_scan_with_llm_consent(app, tree, tmp_path, monkeypatch):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    fake = bin_dir / "claude"
    fake.write_text(FAKE_CLAUDE.format(python=sys.executable))
    fake.chmod(fake.stat().st_mode | stat.S_IEXEC)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    call("POST", "/api/app/settings", {"llm_consent": True})
    assert call("POST", "/api/app/claude/test", {})[1]["ok"] is True
    status, job, _ = call("POST", "/api/app/scan", {"root": str(tree), "reach": False, "llm": True,
                                                    "cves": ["CVE-2023-40105", "CVE-2023-40094"]})
    assert status == 200
    done = wait(job["id"])
    assert done.state == "done", done.log[-10:]
    res = call("GET", f"/api/app/scan/{job['id']}/result")[1]
    assert res["summary"]["provider"] == "claude-cli"
    assert res["summary"]["llm_used"] == len(res["rows"]) > 0
    assert all(r["llm_priority"] == 5 for r in res["rows"])


def test_rank_without_git(tmp_path, monkeypatch):
    """git 이 없는 PC (앱 사용자): revision 확인이 예외 없이 '불일치'로 끝나야 한다."""
    from aosp1day import prioritize
    monkeypatch.setenv("PATH", str(tmp_path / "empty"))
    rc = prioritize.revision_check({"aosp_revision": ""}, tmp_path)
    assert rc["aosp_root"] == "" and rc["match"] is False


@pytest.mark.skipif(not HAS_TS, reason="tree-sitter 없음")
def test_scan_with_emulator_step(app, tree):
    """에뮬레이터 확인을 켜면 avd 단계가 돈다. Windows 가 아니면 시험 묶음만 만들고 성공으로 끝난다."""
    status, job, _ = call("POST", "/api/app/scan", {"root": str(tree), "reach": False, "avd": True, "extended": True,
                                                    "cves": ["CVE-2023-40109"]})
    assert status == 200
    done = wait(job["id"])
    assert done.state == "done", done.log[-10:]
    assert done.avd and done.extended
    assert [(s.name, s.state) for s in done.steps][-1] == ("avd", "done")
    res = call("GET", f"/api/app/scan/{job['id']}/result")[1]
    avd = res["summary"]["avd"]
    assert avd is not None and avd["ran"] is (os.name == "nt" and avd["targets"] > 0)
    work = Path(avd["work"])
    assert work.is_relative_to(runtime.app_dir()) and (work / "probes.json").is_file()
    assert (work / "run.bat").is_file() and (work / "app/java/kr/meonjalgwi/m8probe/MainActivity.java").is_file()
    assert call("GET", "/api/app/state")[1]["windows"] is (os.name == "nt")


def test_broken_job_file_is_skipped(app, tmp_path):
    """앱이 job.json 을 쓰다 꺼져 빈 파일이 남아도 상태·기록 API 는 동작해야 한다."""
    d = jobs.scans_dir() / "20261213-040638-d1cbd2"
    d.mkdir(parents=True)
    (d / "job.json").write_text("")
    status, st, _ = call("GET", "/api/app/state")
    assert status == 200 and all(h["id"] != d.name for h in st["history"])
    assert call("GET", f"/api/app/job/{d.name}")[0] == 404


def test_emulator_confirmed_rows_come_first(app):
    job = jobs.Job(id="20261213-050000-abcdef", root="/x", cves=[], reach=False, llm=False, created=0.0)
    job.out.mkdir(parents=True)
    cands = [{"id": "a", "cve_id": "C"}, {"id": "b", "cve_id": "C", "filters": {"avd": {"verdict": "hold"}}},
             {"id": "c", "cve_id": "C", "filters": {"avd": {"verdict": "confirmed"}}}]
    (job.out / "candidates.json").write_text(json.dumps({"candidates": cands}))
    (job.out / "ranked_candidates.json").write_text(json.dumps({"candidates": [{"id": "a", "rank": 1}, {"id": "b", "rank": 2}, {"id": "c", "rank": 3}]}))
    _, rows = app_api._merged(job)
    assert [r["id"] for r in rows] == ["c", "b", "a"]


def test_claude_found_in_default_install_dir_without_path(tmp_path, monkeypatch):
    """Windows 설치 프로그램이 PATH 를 못 고쳐도 ~/.local/bin 의 claude 를 찾는다."""
    from aosp1day import llm
    bindir = tmp_path / ".local" / "bin"
    bindir.mkdir(parents=True)
    exe = bindir / ("claude.exe" if os.name == "nt" else "claude")
    exe.write_text("")
    monkeypatch.setattr(llm.shutil, "which", lambda name: None)
    monkeypatch.setattr(llm.Path if hasattr(llm, "Path") else __import__("pathlib").Path, "home", staticmethod(lambda: tmp_path))
    assert llm.find_claude() == str(exe)
