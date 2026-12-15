"""M8 판정: PC 에서 모은 logcat -> 후보별 판정.

판정 기준은 결과를 보기 전에 정한 것이다 (docs/avd-verify.md). 코드를 바꾸면 문서도 같이 바꾼다.

  confirmed (확인된 후보)  : Z 가 SecurityException(또는 oneway), B 구간에 system_server 의
                            "android.graphics.Rect cannot be cast" (= 앱이 고른 클래스를 먼저 만듦),
                            N 구간에 Rect 흔적 없음, B 가 앱에 BadParcelableException 이 아님
  fp                       : B 가 앱에 BadParcelableException (서버가 만들기 전에 타입 검사)
  hold (판단 보류)          : 서비스를 못 얻음, Z 가 기대와 다름, Rect 생성 흔적 없음(필드가 범용 타입이면
                            형 변환 실패가 안 남을 수 있음), N 대조군 오염, 실행이 끝나지 않음 등
"""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path

_LINE = re.compile(r"^(\d\d-\d\d \d\d:\d\d:\d\d\.\d+)\s+(\d+)\s+(\d+)\s+([VDIWEF])\s+(\S+)\s*:\s?(.*)$")
_SYS_TAGS = {"ActivityManager", "ActivityTaskManager", "PackageManager", "WindowManager", "SystemServer",
             "JobScheduler", "AlarmManager", "SystemServerTiming"}
_RECT_CAST = re.compile(r"android\.graphics\.Rect cannot be cast to (?:class )?([\w.$]+)")
_BAD_PARCEL = re.compile(r"Bad\w*ParcelableException")


@dataclass
class Verdict:
    probe_id: str
    candidate_id: str
    verdict: str                 # confirmed | fp | hold
    reason: str
    results: dict = field(default_factory=dict)     # 조건 -> 앱 결과
    evidence: list[str] = field(default_factory=list)
    cast_to: str = ""
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


def read_logcat(path: Path) -> list[str]:
    raw = Path(path).read_bytes()
    if raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        text = raw.decode("utf-16")
    else:
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError:
            text = raw.decode("utf-16", errors="replace") if b"\x00" in raw[:200] else raw.decode("latin-1")
    return text.replace("\r", "").split("\n")


def _parse(lines):
    out = []
    for i, ln in enumerate(lines):
        m = _LINE.match(ln)
        if m:
            ts, pid, tid, lvl, tag, msg = m.groups()
            out.append({"i": i, "ts": ts, "pid": int(pid), "tag": tag, "msg": msg, "raw": ln})
    return out


def system_server_pids(entries) -> set[int]:
    """시스템 서비스 태그를 가장 많이 남긴 pid (재시작이 있었으면 비슷하게 많은 pid 도)."""
    c = Counter(e["pid"] for e in entries if e["tag"] in _SYS_TAGS)
    if not c:
        return set()
    top = c.most_common(1)[0][1]
    return {p for p, n in c.items() if n >= 0.3 * top}


def judge(plan: dict, logcat_lines: list[str]) -> tuple[list[Verdict], dict]:
    entries = _parse(logcat_lines)
    ss = system_server_pids(entries)
    probe_lines = [e for e in entries if e["tag"] == "M8PROBE"]
    device = next((e["msg"] for e in probe_lines if e["msg"].startswith("DEVICE|")), "")
    finished = any(e["msg"] == "ALL|DONE" for e in probe_lines)
    meta = {"device": device, "finished": finished, "system_server_pids": sorted(ss),
            "app_uid": (re.search(r"uid=(\d+)", device).group(1) if "uid=" in device else "")}

    # 조건별 구간 (START~END 줄 번호) 과 앱 결과
    spans: dict[tuple[str, str], list[int]] = {}
    results: dict[str, dict[str, str]] = {}
    for e in probe_lines:
        parts = e["msg"].split("|", 3)
        if len(parts) < 3:
            continue
        pid_, cond, kind = parts[0], parts[1], parts[2]
        if kind == "START":
            spans[(pid_, cond)] = [e["i"], e["i"]]
        elif kind == "END" and (pid_, cond) in spans:
            spans[(pid_, cond)][1] = e["i"]
        elif kind == "RESULT":
            results.setdefault(pid_, {})[cond] = parts[3] if len(parts) > 3 else ""

    def server_lines(pid_: str, cond: str) -> list[str]:
        sp = spans.get((pid_, cond))
        if not sp:
            return []
        lo, hi = sp
        return [e["raw"] for e in entries if lo <= e["i"] <= hi and e["pid"] in ss and e["tag"] != "M8PROBE"
                and ("android.graphics.Rect" in e["msg"] or "ClassCastException" in e["msg"]
                     or _BAD_PARCEL.search(e["msg"]) or "Uncaught remote exception" in e["msg"])]

    verdicts: list[Verdict] = []
    for p in plan.get("probes", []):
        pid_ = p["id"]
        res = results.get(pid_, {})
        v = Verdict(pid_, p["candidate_id"], "hold", "", res, warnings=list(p.get("warnings", [])))
        if not finished and not res:
            v.reason = "실행 기록 없음 (앱이 끝나지 않음)"
            verdicts.append(v)
            continue
        if "ALL" in res:
            v.reason = f"실행 못 함: {res['ALL']}"
            verdicts.append(v)
            continue
        b_srv = server_lines(pid_, "B")
        n_srv = server_lines(pid_, "N")
        v.evidence = b_srv[:6]
        cast = next((m.group(1) for ln in b_srv for m in [_RECT_CAST.search(ln)] if m), "")
        v.cast_to = cast
        z_ok = p.get("oneway") or "SecurityException" in res.get("Z", "")
        n_dirty = any("android.graphics.Rect" in ln for ln in n_srv)
        b_app = res.get("B", "")
        if _BAD_PARCEL.search(b_app):
            v.verdict, v.reason = "fp", "B 에서 앱에 BadParcelableException: 서버가 만들기 전에 타입을 검사함"
        elif not z_ok:
            v.reason = f"Z 대조군이 기대와 다름 ({res.get('Z', '')}): 트랜잭션 코드·서비스 확인 필요"
        elif cast and not n_dirty:
            v.verdict = "confirmed"
            v.reason = f"권한 없는 앱이 보낸 Rect 를 system_server 가 먼저 만든 뒤 {cast} 로 형 변환하다 실패"
        elif cast and n_dirty:
            v.reason = "B 에 Rect 생성 흔적이 있으나 N 대조군에도 Rect 흔적 (구간 겹침 의심)"
        else:
            v.reason = "Rect 생성 흔적 없음 (필드가 범용 타입이면 형 변환 실패가 안 남음, 또는 앞부분 바이트 어긋남)"
        verdicts.append(v)
    return verdicts, meta


def merge_into_candidates(cands: list[dict], verdicts: list[Verdict]) -> int:
    """후보 filters.avd 에 판정을 기록 (같은 후보에 여러 probe 면 confirmed > fp > hold 우선)."""
    rank = {"confirmed": 0, "fp": 1, "hold": 2}
    best: dict[str, Verdict] = {}
    for v in verdicts:
        cur = best.get(v.candidate_id)
        if cur is None or rank[v.verdict] < rank[cur.verdict]:
            best[v.candidate_id] = v
    n = 0
    for c in cands:
        v = best.get(c.get("id", ""))
        if v:
            c.setdefault("filters", {})["avd"] = {"verdict": v.verdict, "reason": v.reason, "probe": v.probe_id,
                                                  "cast_to": v.cast_to}
            n += 1
    return n
