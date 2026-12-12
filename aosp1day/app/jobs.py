"""스캔 작업: scan-rules → reach(선택) → filter-candidates → rank-candidates → verify-avd run(선택) 을
하위 프로세스로 차례로 돌린다.

결과는 앱 저장 폴더(runtime.app_dir()/scans/<id>/)에만 쓴다. 리포·공개 산출물과 섞이지 않으므로
L5 마스킹 없이 원래 위치·코드를 보여준다 (사용자 자신의 코드).
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import threading
import time
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path

from aosp1day.app import runtime

ID_RE = re.compile(r"^\d{8}-\d{6}-[0-9a-f]{6}$")
MAX_LOG = 400


@dataclass
class Step:
    name: str
    state: str = "pending"      # pending | running | done | failed | skipped
    rc: int | None = None
    seconds: float | None = None


@dataclass
class Job:
    id: str
    root: str
    cves: list[str]
    reach: bool
    llm: bool
    created: float
    avd: bool = False           # 에뮬레이터 확인 (verify-avd run, Windows 에서만 실제 실행)
    extended: bool = False      # 확장 스캔 범위 (apex·media·SystemUI 등, AOSP1DAY_SCOPE=extended)
    state: str = "running"      # running | done | failed | cancelled
    steps: list[Step] = field(default_factory=list)
    log: list[str] = field(default_factory=list)
    error: str = ""

    @property
    def out(self) -> Path:
        return scans_dir() / self.id

    def to_dict(self) -> dict:
        return asdict(self)

    def save(self) -> None:
        self.out.mkdir(parents=True, exist_ok=True)
        # 앱이 저장 중에 꺼져도 빈 파일이 남지 않게 임시 파일에 쓰고 바꿔 넣는다
        tmp = self.out / "job.json.tmp"
        tmp.write_text(json.dumps(self.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, self.out / "job.json")


def scans_dir() -> Path:
    d = runtime.app_dir() / "scans"
    d.mkdir(parents=True, exist_ok=True)
    return d


_JOBS: dict[str, Job] = {}
_PROCS: dict[str, subprocess.Popen] = {}
_LOCK = threading.Lock()


def _new_id() -> str:
    return time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]


def commands(job: Job) -> list[tuple[str, list[str] | None]]:
    out, root = str(job.out), job.root
    rank = ["rank-candidates", "--aosp-root", root, "--output-root", out, "--allow-revision-mismatch"]
    rank += ["--provider", "claude-cli", "--send-to-llm"] if job.llm else ["--provider", "none"]
    cands = str(job.out / "candidates.json")
    return [
        ("scan", ["scan-rules", *job.cves, "--aosp-root", root, "--output-root", out, "--allow-revision-mismatch"]),
        ("reach", ["reach", "--aosp-root", root, "--output-root", out] if job.reach else None),
        ("filter", ["filter-candidates", "--candidates", cands, "--aosp-root", root, "--out", cands]),
        ("rank", rank),
        ("avd", ["verify-avd", "run", "--candidates", cands, "--aosp-root", root, "--work", str(job.out / "avd")]
         if job.avd else None),
    ]


STEP_NAMES = ("scan", "reach", "filter", "rank", "avd")


def _run(job: Job) -> None:
    env = dict(os.environ, PYTHONIOENCODING="utf-8", PYTHONUTF8="1")
    if job.extended:
        env["AOSP1DAY_SCOPE"] = "extended"
    flags = {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)} if os.name == "nt" else {}
    try:
        for step, (name, args) in zip(job.steps, commands(job)):
            if job.state == "cancelled":
                step.state = "skipped"
                continue
            if args is None:
                step.state = "skipped"
                continue
            step.state = "running"
            job.save()
            t0 = time.time()
            proc = subprocess.Popen(runtime.cli_cmd(*args), cwd=runtime.data_root(), env=env, text=True,
                                    encoding="utf-8", errors="replace", stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, **flags)
            with _LOCK:
                _PROCS[job.id] = proc
            for line in proc.stdout:  # type: ignore[union-attr]
                line = line.rstrip()
                job.log.append(line if line.startswith("[") else f"[{name}] {line}")
                del job.log[:-MAX_LOG]
            step.rc = proc.wait()
            step.seconds = round(time.time() - t0, 1)
            with _LOCK:
                _PROCS.pop(job.id, None)
            if job.state == "cancelled":
                step.state = "failed"
                break
            step.state = "done" if step.rc == 0 else "failed"
            if step.rc != 0:
                job.state = "failed"
                job.error = f"{name} 단계 실패 (code {step.rc})"
                break
        if job.state == "running":
            job.state = "done"
    except Exception as e:  # noqa: BLE001 - 작업 스레드는 상태로만 실패를 알린다
        job.state, job.error = "failed", f"{type(e).__name__}: {e}"
    finally:
        for s in job.steps:
            if s.state in ("pending", "running"):
                s.state = "skipped"
        job.save()


def start(root: str, cves: list[str], reach: bool, llm: bool, avd: bool = False, extended: bool = False) -> Job:
    job = Job(id=_new_id(), root=root, cves=list(cves), reach=reach, llm=llm, created=time.time(),
              avd=avd, extended=extended, steps=[Step(n) for n in STEP_NAMES])
    job.save()
    with _LOCK:
        _JOBS[job.id] = job
    threading.Thread(target=_run, args=(job,), daemon=True).start()
    return job


def cancel(job_id: str) -> bool:
    job = get(job_id)
    if job is None or job.state != "running":
        return False
    job.state = "cancelled"
    with _LOCK:
        proc = _PROCS.get(job_id)
    if proc is not None:
        proc.kill()
    return True


def get(job_id: str) -> Job | None:
    if not ID_RE.match(job_id or ""):
        return None
    with _LOCK:
        if job_id in _JOBS:
            return _JOBS[job_id]
    f = scans_dir() / job_id / "job.json"
    if not f.is_file():
        return None
    try:
        d = json.loads(f.read_text(encoding="utf-8"))
        d["steps"] = [Step(**s) for s in d.get("steps", [])]
        job = Job(**d)
    except (json.JSONDecodeError, OSError, TypeError, ValueError):
        return None             # 깨진 기록(앱이 저장 중에 꺼짐)은 건너뛴다
    if job.state == "running":     # 앱이 꺼졌던 작업
        job.state, job.error = "failed", "앱이 종료되어 중단됨"
    return job


def history(limit: int = 20) -> list[dict]:
    rows = []
    for d in sorted(scans_dir().iterdir(), reverse=True):
        job = get(d.name) if d.is_dir() else None
        if job is None:
            continue
        n = None
        f = job.out / "candidates.json"
        if f.is_file():
            try:
                n = len(json.loads(f.read_text(encoding="utf-8")).get("candidates", []))
            except (json.JSONDecodeError, OSError):
                n = None
        rows.append({"id": job.id, "root": job.root, "state": job.state, "created": job.created,
                     "cves": job.cves, "reach": job.reach, "llm": job.llm, "avd": job.avd, "candidates": n})
        if len(rows) >= limit:
            break
    return rows
