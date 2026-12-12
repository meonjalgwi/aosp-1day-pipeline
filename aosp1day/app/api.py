"""앱 전용 API (aosp1day app 으로 띄웠을 때만 web/server.py 가 연결한다).

GET  /api/app/state                     설정·Claude 상태·스캔할 수 있는 규칙·최근 스캔
POST /api/app/settings                  {"llm_consent": bool}
POST /api/app/claude/test               Claude Code 연결 시험 (짧은 프롬프트, 후보 코드 안 보냄)
POST /api/app/claude/login              터미널 창에서 claude 실행
POST /api/app/pick-folder               폴더 선택 창 (tkinter). 실패하면 {"path": ""}
POST /api/app/scan                      {"root", "cves", "reach", "llm"} → 작업 시작
GET  /api/app/job/<id>                  진행 상태·로그
POST /api/app/job/<id>/cancel
GET  /api/app/scan/<id>/result          후보 목록 (순위·점수·도달성·LLM 답)
GET  /api/app/scan/<id>/candidate/<n>   후보 상세 (사용자 트리에서 앞뒤 코드 포함)
GET  /api/app/scan/<id>/export          결과 JSON 내려받기
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

from aosp1day.app import claude, jobs, runtime
from aosp1day.dashboard import data

SETTINGS_FILE = "settings.json"
CONTEXT_LINES = 8


class BadRequest(ValueError):
    pass


# ------------------------------------------------------------------ settings
def load_settings() -> dict:
    f = runtime.app_dir() / SETTINGS_FILE
    s = {"llm_consent": None, "consent_at": None}     # None = 아직 묻지 않음 (첫 실행 화면)
    if f.is_file():
        try:
            s.update(json.loads(f.read_text(encoding="utf-8")))
        except (json.JSONDecodeError, OSError):
            pass
    return s


def save_settings(body: dict) -> dict:
    s = load_settings()
    if "llm_consent" in body:
        if not isinstance(body["llm_consent"], bool):
            raise BadRequest("llm_consent must be bool")
        s["llm_consent"] = body["llm_consent"]
        s["consent_at"] = time.time()
    (runtime.app_dir() / SETTINGS_FILE).write_text(json.dumps(s, ensure_ascii=False, indent=2), encoding="utf-8")
    return s


# ------------------------------------------------------------------ rules
def rules() -> list[dict]:
    """스캔에 쓸 수 있는 규칙: READY 이고 패턴 파일이 있는 CVE (scan-rules 가 차분 검증 PASS 만 다시 고른다)."""
    root = runtime.data_root()
    out = []
    for e in data.load_cve_list(root):
        if "READY" not in e.status_values or not (root / "patterns" / f"{e.cve_id}.json").is_file():
            continue
        out.append({"cve": e.cve_id, "component": e.component, "severity": e.severity, "type": e.advisory_type,
                    "pattern_type": e.pattern_type, "subject": e.subject})
    return out


def state() -> dict:
    return {"app": True, "windows": os.name == "nt", "settings": load_settings(), "claude": claude.status(), "rules": rules(),
            "history": jobs.history(), "scans_dir": str(jobs.scans_dir())}


# ------------------------------------------------------------------ scan
def check_root(root: str) -> Path:
    p = Path(root).expanduser()
    if not root or not p.is_dir():
        raise BadRequest("폴더가 없습니다")
    if not ((p / "services").is_dir() or (p / "core" / "java").is_dir()):
        raise BadRequest("frameworks/base 폴더가 아닌 것 같습니다 (services/ 또는 core/java/ 가 없음)")
    return p.resolve()


def start_scan(body: dict) -> dict:
    root = check_root(str(body.get("root") or ""))
    known = {r["cve"] for r in rules()}
    cves = body.get("cves") or sorted(known)
    if not isinstance(cves, list) or not cves or any(c not in known for c in cves):
        raise BadRequest("알 수 없는 규칙")
    llm = bool(body.get("llm"))
    if llm and load_settings().get("llm_consent") is not True:
        raise BadRequest("LLM 외부 전송 동의가 없습니다")
    if llm and not claude.status()["installed"]:
        raise BadRequest("Claude Code 가 설치되어 있지 않습니다")
    job = jobs.start(str(root), cves, reach=bool(body.get("reach", True)), llm=llm,
                     avd=bool(body.get("avd")), extended=bool(body.get("extended")))
    return job.to_dict()


def job_state(job_id: str) -> dict | None:
    job = jobs.get(job_id)
    return job.to_dict() if job else None


def _read(path: Path) -> dict | None:
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None
    except (json.JSONDecodeError, OSError):
        return None


def _merged(job: jobs.Job) -> tuple[dict | None, list[dict]]:
    cand_doc = _read(job.out / "candidates.json")
    if cand_doc is None:
        return None, []
    ranked = {x["id"]: x for x in (_read(job.out / "ranked_candidates.json") or {}).get("candidates", [])}
    rows = []
    for c in cand_doc.get("candidates", []):
        r = ranked.get(c["id"], {})
        rows.append(dict(c, rank=r.get("rank"), score=r.get("score"), rule_score=r.get("rule_score"),
                         llm_score=r.get("llm_score"), llm=r.get("llm"), provenance=r.get("provenance")))
    # 에뮬레이터에서 확인된 후보를 맨 위로, 판단 보류를 그다음으로 (그 안에서는 우선순위 순)
    avd_order = {"confirmed": 0, "hold": 1}
    rows.sort(key=lambda x: (avd_order.get(((x.get("filters") or {}).get("avd") or {}).get("verdict"), 2),
                             x["rank"] is None, x["rank"] or 0, x["id"]))
    return cand_doc, rows


ROW_KEYS = ("id", "cve_id", "template_id", "file", "cls", "method", "line", "api", "receiver", "reachability",
            "rank", "score", "rule_score", "llm_score")


def result(job_id: str) -> dict | None:
    job = jobs.get(job_id)
    if job is None:
        return None
    doc, rows = _merged(job)
    ranked = _read(job.out / "ranked_candidates.json") or {}
    return {
        "job": job.to_dict(),
        "summary": None if doc is None else {
            "aosp_root": doc.get("aosp_root"), "aosp_revision": doc.get("aosp_revision"),
            "revision_matches": doc.get("revision_matches"),
            "scanned_at": doc.get("scanned_at"), "rules": doc.get("rules", []), "excluded": doc.get("excluded", []),
            "reach": (doc.get("meta") or {}).get("reach"), "logic_filter": (doc.get("meta") or {}).get("logic_filter"),
            "avd": (doc.get("meta") or {}).get("avd"), "llm_used": ranked.get("llm_used"),
            "llm_errors": ranked.get("llm_errors", [])[:5], "provider": ranked.get("provider"),
        },
        "rows": [{k: r.get(k) for k in ROW_KEYS} | {"llm_priority": (r.get("llm") or {}).get("priority")} | _filter_cols(r)
                 for r in rows],
    }


def _filter_cols(c: dict) -> dict:
    """논리 필터(filters.logic)·에뮬레이터 확인(filters.avd) 요약 열."""
    f = c.get("filters") or {}
    logic, avd = f.get("logic") or {}, f.get("avd") or {}
    return {"logic_drop": logic.get("drop"), "logic_reasons": logic.get("reasons") or [],
            "avd": avd.get("verdict")}


def _context(root: Path, rel: str, line: int) -> dict | None:
    f = (root / rel).resolve()
    try:
        f.relative_to(root.resolve())
    except ValueError:
        return None
    if not f.is_file() or not line:
        return None
    lines = f.read_text(encoding="utf-8", errors="replace").splitlines()
    a, b = max(1, line - CONTEXT_LINES), min(len(lines), line + CONTEXT_LINES)
    return {"start": a, "line": line, "text": "\n".join(lines[a - 1:b])}


def candidate(job_id: str, idx: int) -> dict | None:
    job = jobs.get(job_id)
    if job is None:
        return None
    _, rows = _merged(job)
    if not 0 <= idx < len(rows):
        return None
    c = rows[idx]
    return dict(c, context=_context(Path(job.root), c.get("file", ""), int(c.get("line") or 0)))


def export(job_id: str) -> tuple[str, bytes] | None:
    job = jobs.get(job_id)
    if job is None:
        return None
    doc, rows = _merged(job)
    body = {"job": job.to_dict(), "scan": {k: v for k, v in (doc or {}).items() if k != "candidates"},
            "candidates": rows}
    return f"aosp1day-scan-{job.id}.json", json.dumps(body, ensure_ascii=False, indent=2).encode("utf-8")


def pick_folder() -> dict:
    """네이티브 폴더 선택 창. tkinter 가 없거나 화면이 없으면 빈 값 (UI 는 경로 직접 입력으로 대신)."""
    try:
        import tkinter
        from tkinter import filedialog
        tk = tkinter.Tk()
        tk.withdraw()
        tk.attributes("-topmost", True)
        path = filedialog.askdirectory(title="frameworks/base 폴더 선택", mustexist=True)
        tk.destroy()
        return {"path": path or ""}
    except Exception:  # noqa: BLE001 - 창을 못 띄우는 환경
        return {"path": "", "unavailable": True}
