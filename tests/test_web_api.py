"""M10 웹 대시보드 (aosp1day/web) — API 응답과 L5 공개 기준.

서버를 띄우지 않고 server.route() 를 직접 부른다 (실제 저장소 데이터).
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from aosp1day.dashboard import data
from aosp1day.web import api, server

ROOT = Path(__file__).resolve().parents[1]
# L5 원본(마스킹 전) 결과: 팀 비공개 보관소에서 받아 로컬에만 둔다 (docs/limitations.md L5, run-guide 5절). 커밋 안 됨.
PRIVATE_DIR = Path(os.environ.get("AOSP1DAY_L5_PRIVATE_DIR", ROOT / "output" / "private"))
PAGES = ("overview", "patterns", "rules", "candidates")


def _get(path: str, query: dict | None = None) -> tuple[int, dict | bytes]:
    status, ctype, body, _ = server.route(path, {k: [v] for k, v in (query or {}).items()})
    return status, json.loads(body) if ctype.startswith("application/json") else body


def _cves() -> list[str]:
    return [c["id"] for c in api.meta()["cves"]]


# ----------------------------------------------------------------- 응답 모양


def test_meta_lists_every_cve_with_status_counts() -> None:
    status, m = _get("/api/meta")
    assert status == 200
    assert m["total"] == len(data.load_cve_list()) == len(m["cves"])
    assert m["status_counts"] == data.status_counts(data.load_cve_list())
    assert m["default_cve"] == api.DEFAULT_CVE
    assert m["scan_target"]["branch"].startswith("android")


@pytest.mark.parametrize("page", PAGES)
def test_every_cve_every_page_answers(page: str) -> None:
    for cve in _cves():
        status, body = _get(f"/api/cve/{cve}/{page}")
        assert status == 200, (cve, page, body)


def test_unknown_cve_and_page_are_404() -> None:
    assert _get("/api/cve/CVE-1999-0001/overview")[0] == 404
    assert _get("/api/cve/CVE-2024-0037/nope")[0] == 404
    assert _get("/api/report", {"cve": "../../etc"})[0] == 400


def test_static_files_stay_inside_their_folders() -> None:
    assert _get("/")[0] == 200
    assert _get("/static/app.js")[0] == 200
    assert _get("/static/fonts/Pretendard-Regular.woff2")[0] == 200
    for bad in ("/static/../api.py", "/static/fonts/../../cli.py", "/static/%2e%2e/api.py"):
        assert _get(bad)[0] == 404, bad


def test_overview_matches_streamlit_numbers() -> None:
    cve = "CVE-2024-0037"
    o = api.overview(cve)
    cands = data.load_candidates(cve)
    assert o["kpi"]["candidates"] == len(cands)
    assert o["kpi"]["rule_status"] == data.load_rule_result(cve).status
    assert o["info"]["changed_methods"] == next(e for e in data.load_cve_list() if e.cve_id == cve).changed_methods
    assert o["latest"]["state"] == "checked" and o["latest"]["evidence"]


def test_overview_suspect_all_fp_real() -> None:
    """CVE-2026-0014: 원래 패치 모양은 없지만(미반영 의심) 후보 8건 모두 fp → all_fp 로 L5 문구를 바꾼다."""
    o = api.overview("CVE-2026-0014")
    assert o["latest"]["state"] == "suspect" and o["latest"]["all_fp"] == 8
    assert data.SUSPECT_FP_HELP in o["latest"]["help"] and "evidence" not in o["latest"]


def test_rules_raw_json_has_no_absolute_paths() -> None:
    for cve in _cves():
        r = api.rules(cve)
        if r["missing"]:
            continue
        text = json.dumps([r["validation"], r["rule_json"], r["before_hits"], r["after_hits"]], ensure_ascii=False)
        assert str(ROOT) not in text


def test_candidates_states() -> None:
    assert api.candidates("CVE-2024-0037")["state"] == "ok"
    assert api.candidates("CVE-2023-21113")["state"] == "not_target"     # NEEDS_WORK, 스캔 대상 아님


# ----------------------------------------------------------------- L5


def _private_secrets() -> tuple[set[str], int]:
    """labels.json·candidates.json 에서 직접 꺼낸 비공개 후보 값 (tests/test_dashboard_app.py::_private_values 와 같은 기준).

    file:줄 · snippet · note · 원본 후보 id 는 항상 본다. 마스킹된 값(':masked-N', '(비공개: L5)')은 뺀다.
    """
    labels = json.loads((ROOT / "examples/output/labels.json").read_text(encoding="utf-8"))["labels"]
    secret: set[str] = set()
    n_private = 0
    for folder in sorted((ROOT / "examples/output").glob("CVE-*")):
        path = folder / "candidates.json"
        if not path.is_file():
            continue
        for c in json.loads(path.read_text(encoding="utf-8"))["candidates"]:
            if not data.is_private(c, {"labels": labels}):
                continue
            n_private += 1
            if c.get("id") and ":masked-" not in c["id"]:
                secret.add(c["id"])
            for ref in (c.get("location") or {}, (c.get("matched") or {}).get("sink") or {}):
                file, line = ref.get("file"), ref.get("start_line")
                if file and file != data.L5_MASK:
                    secret.add(f"{file}:{line}")
                if ref.get("snippet") and ref["snippet"] != data.L5_MASK:
                    secret.add(ref["snippet"])
            note = (labels.get(c.get("id", "")) or {}).get("note")
            if note and note != data.L5_MASK:      # #79 이후 note 자리에는 가림 문구만 남음
                secret.add(note)
    return secret, n_private


def test_no_private_candidate_leak_in_any_response() -> None:
    secret, n_private = _private_secrets()
    assert n_private > 0                     # 실제 데이터에 비공개 후보가 있어야 의미 있는 검사
    bodies: list[str] = [server.route("/api/meta", {})[2].decode("utf-8")]
    for cve in _cves():
        for page in PAGES:
            bodies.append(server.route(f"/api/cve/{cve}/{page}", {})[2].decode("utf-8"))
        rep = api.report(cve)
        bodies.append(json.dumps(rep, ensure_ascii=False))
        for name in rep["cve_report"]["files"]:
            bodies.append(server.route(f"/api/report/file/{name}", {"cve": [cve]})[2].decode("utf-8", "replace"))
    for name in api.report()["public_report"]["files"]:
        bodies.append(server.route(f"/api/report/file/{name}", {})[2].decode("utf-8", "replace"))
    shown = "\n".join(bodies)
    # JSON 안에서는 따옴표·역슬래시가 escape 되므로 원문과 escape 된 꼴을 둘 다 본다
    leaked = sum(1 for s in secret if s in shown or json.dumps(s, ensure_ascii=False)[1:-1] in shown)
    if leaked:   # 값 자체는 출력하지 않음 (L5)
        pytest.fail(f"비공개 값 {leaked}개 / {len(secret)}개가 응답에 나옴", pytrace=False)


def test_private_rows_are_masked_and_have_no_detail() -> None:
    seen = 0
    for cve in _cves():
        c = api.candidates(cve)
        for row, detail in zip(c["rows"], c["details"]):
            if row["private"]:
                seen += 1
                assert [row["service"], row["method"], row["sink"]] == [data.PRIVATE_TEXT] * 3
                assert detail is None
            else:
                assert detail is not None and detail["location"]
    assert seen > 0


def test_report_file_only_serves_public_or_selected_cve_files() -> None:
    pub = api.report()["public_report"]
    if pub["status"] == "ok":
        for name in pub["files"]:
            assert _get(f"/api/report/file/{name}")[0] == 200
    assert _get("/api/report/file/labels.json")[0] == 404
    assert _get("/api/report/file/candidates.json", {"cve": "CVE-2024-0037"})[0] == 404


# ----------------------------------------------------------------- L5 원본으로 실제 값 비교 (로컬 전용)


def _refs(c: dict) -> list[dict]:
    """후보 하나의 위치 정보 묶음. 대시보드 형식(location·matched.sink)과 스캐너 평면 형식(file·line·snippet) 둘 다."""
    refs = [c.get("location") or {}, (c.get("matched") or {}).get("sink") or {}]
    if c.get("file"):
        refs.append({"file": c["file"], "start_line": c.get("line"), "snippet": c.get("snippet"), "method": c.get("method")})
    return [r for r in refs if isinstance(r, dict)]


def _original_secrets(private: Path) -> set[str]:
    """원본 labels.json + 원본 후보 파일(<dir>/candidates.json, <dir>/<CVE>/candidates.json)에서 비공개 후보 값."""
    labels_doc = json.loads((private / "labels.json").read_text(encoding="utf-8"))
    files = [private / "candidates.json", *sorted(private.glob("CVE-*/candidates.json"))]
    public_files: set[str] = set()
    privates: list[dict] = []
    for f in files:
        if not f.is_file():
            continue
        for c in json.loads(f.read_text(encoding="utf-8")).get("candidates", []):
            if data.is_private(c, labels_doc):
                privates.append(c)
            else:
                public_files |= {r["file"] for r in _refs(c) if r.get("file")}
    secret: set[str] = set()
    for c in privates:
        if c.get("id") and ":masked-" not in c["id"]:
            secret.add(c["id"])
        for r in _refs(c):
            if r.get("file") and r.get("start_line"):
                secret.add(f"{r['file']}:{r['start_line']}")
            if r.get("snippet") and r["snippet"] != data.L5_MASK:
                secret.add(r["snippet"])
        note = data.label_entry(c, labels_doc).get("note")
        if note and note != data.L5_MASK:
            secret.add(note)
    return secret


def _overlay_root(tmp: Path, private: Path) -> Path:
    """저장소를 그대로 가리키되, examples/output 의 labels.json·<CVE>/candidates.json 만 원본으로 바꾼 임시 루트."""
    root = tmp / "repo"
    root.mkdir()
    for p in ROOT.iterdir():
        if p.name not in ("examples", "output", ".git"):
            (root / p.name).symlink_to(p)
    out = root / "examples" / "output"
    out.mkdir(parents=True)
    for p in (ROOT / "examples" / "output").iterdir():
        if p.name.startswith("CVE-") and p.is_dir():
            (out / p.name).mkdir()
            for q in p.iterdir():
                (out / p.name / q.name).symlink_to(q)
            orig = private / p.name / "candidates.json"
            if orig.is_file():
                (out / p.name / "candidates.json").unlink(missing_ok=True)
                (out / p.name / "candidates.json").symlink_to(orig)
        elif p.name != "labels.json":
            (out / p.name).symlink_to(p)
    (out / "labels.json").symlink_to(private / "labels.json")
    return root


@pytest.mark.skipif(not (PRIVATE_DIR / "labels.json").is_file(),
                    reason="L5 원본 없음 (output/private/labels.json). 원본을 가진 로컬에서만 실행")
def test_no_leak_with_original_unmasked_data(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """원본(마스킹 전) 데이터를 넣고 화면 API 를 돌려도 비공개 후보의 원래 위치·코드·note·id 가 응답에 없어야 한다.

    저장소 데이터는 이미 마스킹돼 있어 비교할 원본 값이 없으므로(#79), 실제 값 비교는 이 테스트로 한다.
    """
    secret = _original_secrets(PRIVATE_DIR)
    assert secret, "원본에서 비공개 후보 값을 찾지 못함 (labels.json·candidates.json 위치 확인)"
    monkeypatch.setattr(data, "REPO_ROOT", _overlay_root(tmp_path, PRIVATE_DIR))
    monkeypatch.delenv(data.LOCAL_OUTPUT_ENV, raising=False)
    bodies = [json.dumps(api.meta(), ensure_ascii=False)]
    for cve in _cves():
        for page in PAGES:
            bodies.append(server.route(f"/api/cve/{cve}/{page}", {})[2].decode("utf-8"))
        bodies.append(json.dumps(api.report(cve), ensure_ascii=False))
    shown = "\n".join(bodies)
    rows = [r for cve in _cves() for r in api.candidates(cve)["rows"]]
    assert any(r["private"] for r in rows)   # 원본 라벨로도 비공개 행이 있어야 의미 있음
    leaked = sum(1 for s in secret if s in shown or json.dumps(s, ensure_ascii=False)[1:-1] in shown)
    if leaked:   # 값 자체는 출력하지 않음 (L5)
        pytest.fail(f"원본 비공개 값 {leaked}개 / {len(secret)}개가 응답에 나옴", pytrace=False)


# ----------------------------------------------------------------- 정적 판 (GitHub Pages)


def test_static_build_matches_api(tmp_path: Path) -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_static_web", ROOT / "scripts" / "build_static_web.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out = tmp_path / "site"
    mod.build(out)
    html = (out / "index.html").read_text(encoding="utf-8")
    assert "window.AOSP1DAY_STATIC = true" in html and "/static/" not in html
    assert 'url("/static/' not in (out / "app.css").read_text(encoding="utf-8")
    assert json.loads((out / "data" / "meta.json").read_text(encoding="utf-8")) == api.meta()
    for cve in _cves():
        for page in PAGES:
            saved = json.loads((out / "data" / "cve" / cve / f"{page}.json").read_text(encoding="utf-8"))
            assert saved == json.loads(server.route(f"/api/cve/{cve}/{page}", {})[2]), (cve, page)
    assert (out / ".nojekyll").is_file()
    assert not list(out.rglob("labels.json"))      # 원본 파일은 복사하지 않음 (API 응답만)
