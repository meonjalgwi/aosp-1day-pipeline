"""M6. 차분 검증을 통과한 규칙을 AOSP 제한 경로에 적용해 변종 후보(candidates.json)를 만든다.

흐름 (CVE 마다)
1. ``patterns/<CVE>.json`` → 규칙 생성 → 차분 검증 (validate_cve)
2. ``PASS`` 규칙만 스캔한다. ``WARN``·``FAIL``·패턴 없음은 ``excluded`` 에 사유와 함께 남긴다.
3. 스캔 경로는 ``config.scan.paths_for(template_id)`` (예: ``services/*/java/com/android/server/**/*.java``).
   테스트·목 코드는 뺀다.

속도
- 규칙마다 "후보가 될 수 있는 API 이름"(Sink·Target API·unsafe API)이 있으므로, 파일 본문에 그 이름이
  하나도 없으면 파싱하지 않는다.
- 파일은 한 번만 파싱하고, 그 파일에 해당하는 규칙을 모두 적용한다.

후보 판정 근거는 matcher 와 같다 (perm_guard: Sink 앞에 같은 유형 Guard 없음, api_guard: API 앞에 조기 종료
조건 없음, api_usage: unsafe 형태의 API 사용). 실제 취약점인지는 3주차 검토(TP·FP·Unknown)에서 정한다.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import re
import subprocess
from concurrent.futures import ProcessPoolExecutor
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .matcher import _leaf, match_methods, parsed_methods, type_hierarchy
from ..analysis.javatypes import TypeHierarchy
from .spec import RuleSpec
from .templates import build_rule
from .validator import validate_cve

SCHEMA_VERSION = "0.1"
_TEST_DIR = re.compile(r"(^|/)(tests?|testing|mock\w*)/")


@dataclass
class ScanCandidate:
    id: str
    cve_id: str
    rule_id: str
    template_id: str
    file: str
    cls: str
    method: str
    line: int
    api: str
    receiver: str
    snippet: str
    missing_check: dict[str, Any]
    reason: str
    review_status: str = "unreviewed"   # unreviewed | tp | fp | unknown (3주차 검토)


@dataclass
class ScanResult:
    schema_version: str
    aosp_root: str
    aosp_revision: str
    expected_revision: str
    revision_matches: bool
    scanned_at: str
    rules: list[dict[str, Any]] = field(default_factory=list)
    excluded: list[dict[str, Any]] = field(default_factory=list)
    candidates: list[ScanCandidate] = field(default_factory=list)

    ARTIFACT = "candidates.json"

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def key_names(rule: RuleSpec) -> set[str]:
    """이 규칙의 후보가 될 수 있는 호출 이름. 파일 본문에 하나도 없으면 파싱할 필요가 없다."""
    names = {_leaf(t.api) for t in rule.targets if t.api}
    names |= {_leaf(u.name) for u in rule.unsafe_apis if u.name}
    return {n[4:] if n.startswith("new ") else n for n in names}


def missing_check(rule: RuleSpec) -> dict[str, Any]:
    """후보에서 "빠졌다" 고 판단한 검사."""
    if rule.template_id == "perm_guard":
        return {"kind": "guard", "guard_types": rule.guard_types, "guard_apis": rule.guard_apis}
    if rule.template_id == "api_guard":
        return {"kind": "precondition", "predicate_apis": rule.predicate_apis}
    return {"kind": "safe_api", "unsafe": [asdict(u) for u in rule.unsafe_apis],
            "safe": [asdict(s) for s in rule.safe_apis]}


def scan_files(aosp_root: Path, patterns: list[str]) -> list[str]:
    """설정 경로 패턴(glob)에 맞는 .java 파일 (aosp_root 기준 상대 경로, 테스트 제외)."""
    out: set[str] = set()
    for pat in patterns:
        for f in aosp_root.glob(pat):
            rel = f.relative_to(aosp_root).as_posix()
            if f.is_file() and not _TEST_DIR.search(rel):
                out.add(rel)
    return sorted(out)


def git_revision(aosp_root: Path) -> str:
    try:
        return subprocess.run(["git", "-C", str(aosp_root), "rev-parse", "HEAD"], capture_output=True,
                              text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""


_WORKER_HIER: dict[str, TypeHierarchy] = {}


def _hierarchy(root: str) -> TypeHierarchy:
    """프로세스(worker)마다 스캔 트리 기준 상속 지도 하나 (#61·#60 리뷰: 차분 검증과 같은 오버로드 판정)."""
    if root not in _WORKER_HIER:
        _WORKER_HIER[root] = TypeHierarchy([Path(root)])
    return _WORKER_HIER[root]


def _scan_one(args: tuple[str, str, list[dict]]) -> list[dict]:
    """프로세스 하나에서 파일 하나를 파싱하고 해당 규칙들을 적용한다."""
    root, rel, rules = args
    from .spec import ApiShape, MatchTarget  # noqa: F401 (pickle 대신 dict 로 넘김)

    specs = [_rule_from_dict(r) for r in rules]
    try:
        methods = parsed_methods(Path(root) / rel, rel)
    except (OSError, ValueError):
        return []
    out = []
    with type_hierarchy(_hierarchy(root)):
        for spec in specs:
            for h in match_methods(rel, methods, spec):
                out.append({"rule_id": spec.rule_id, **asdict(h)})
    return out


def _rule_from_dict(d: dict) -> RuleSpec:
    from .spec import ApiShape, MatchTarget
    d = dict(d)
    d["targets"] = [MatchTarget(**t) for t in d["targets"]]
    d["unsafe_apis"] = [ApiShape(**u) for u in d["unsafe_apis"]]
    d["safe_apis"] = [ApiShape(**u) for u in d["safe_apis"]]
    return RuleSpec(**d)


def scan(
    cve_ids: list[str],
    *,
    aosp_root: Path,
    paths_for,
    expected_revision: str = "",
    patterns_dir: Path,
    sources_dir: Path,
    output_root: Path,
    max_other_hits: int | None = 0,
    allow_warn: bool = False,
    workers: int = 1,
    inventory: dict[str, dict] | None = None,
    max_tree_hits: int | None = None,
    allow_noisy: bool = False,
) -> ScanResult:
    """CVE 들의 규칙을 검증하고, 통과한 규칙으로 AOSP 제한 경로를 스캔한다.

    max_tree_hits (스캔 범위 노이즈 예산, #80): 차분 검증은 패치 파일 안만 보므로, 스캔 단계에서 설정된 스캔 경로
    안의 후보 수(tree_hits = candidates, 트리 전체가 아님)가 이 수보다 많으면 그 규칙을 NOISY_TREE 로 제외하고
    후보를 내지 않는다. 차분 검증(validate-rule) 결과는 그대로 PASS 다.
    (allow_noisy 면 후보는 남기고 rules 에 noisy=True 만 표시). None 이면 끔.
    """
    revision = git_revision(aosp_root)
    result = ScanResult(
        schema_version=SCHEMA_VERSION, aosp_root=str(aosp_root), aosp_revision=revision,
        expected_revision=expected_revision,
        revision_matches=bool(expected_revision) and revision.startswith(expected_revision[:12]),
        scanned_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )

    accepted: list[RuleSpec] = []
    for cve in cve_ids:
        status = (inventory or {}).get(cve, {}).get("support_status", "")
        if inventory is not None and status and status != "READY":
            result.excluded.append({"cve": cve, "reason": f"NOT_READY:{status}",
                                    "detail": (inventory or {}).get(cve, {}).get("exclude_reason", "")})
            continue
        pattern = patterns_dir / f"{cve}.json"
        if not pattern.is_file():
            result.excluded.append({"cve": cve, "reason": "NO_PATTERN", "detail": str(pattern)})
            continue
        try:
            v = validate_cve(cve, pattern_path=pattern, sources_root=sources_dir / cve,
                             output_root=output_root, max_other_hits=max_other_hits,
                             decl_roots=[aosp_root])
        except (OSError, ValueError) as e:
            result.excluded.append({"cve": cve, "reason": "RULE_ERROR", "detail": str(e)})
            continue
        if v.status == "PASS" or (allow_warn and v.status == "WARN"):
            rule = build_rule(pattern, cve_id=cve, max_other_hits=max_other_hits)
            accepted.append(rule)
            result.rules.append({"cve": cve, "rule_id": rule.rule_id, "template_id": rule.template_id,
                                 "validation": v.status, "scan_paths": paths_for(rule.template_id),
                                 "key_names": sorted(key_names(rule))})
        else:
            result.excluded.append({"cve": cve, "reason": f"VALIDATION_{v.status}", "detail": v.reason})

    # 파일 → 적용할 규칙 (경로 범위 + 본문 이름 필터)
    files_by_rule = {r.rule_id: set(scan_files(aosp_root, paths_for(r.template_id))) for r in accepted}
    all_files = sorted(set().union(*files_by_rule.values())) if files_by_rule else []
    name_re = {r.rule_id: re.compile(r"\b(" + "|".join(map(re.escape, sorted(key_names(r)))) + r")\b")
               for r in accepted if key_names(r)}
    jobs = []
    for rel in all_files:
        try:
            text = (aosp_root / rel).read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        rules = [asdict(r) for r in accepted
                 if rel in files_by_rule[r.rule_id] and r.rule_id in name_re and name_re[r.rule_id].search(text)]
        if rules:
            jobs.append((str(aosp_root), rel, rules))
    for r in result.rules:
        r["files_in_scope"] = len(files_by_rule[r["rule_id"]])
        r["files_parsed"] = sum(1 for j in jobs if any(x["rule_id"] == r["rule_id"] for x in j[2]))

    if workers > 1 and len(jobs) > 1:
        with ProcessPoolExecutor(max_workers=workers) as ex:
            batches = list(ex.map(_scan_one, jobs, chunksize=8))
    else:
        batches = [_scan_one(j) for j in jobs]

    by_rule = {r.rule_id: r for r in accepted}
    seen: set[tuple] = set()
    for hits in batches:
        for h in hits:
            key = (h["rule_id"], h["file"], h["method"], h["line"], h["api"])
            if key in seen:      # F-602 같은 위치·같은 규칙 병합
                continue
            seen.add(key)
            rule = by_rule[h["rule_id"]]
            result.candidates.append(ScanCandidate(
                id=candidate_id(rule.cve_id, rule.rule_id, h["file"], h["method"], h["line"], h["api"]), cve_id=rule.cve_id, rule_id=rule.rule_id,
                template_id=rule.template_id, file=h["file"], cls=h["cls"], method=h["method"], line=h["line"],
                api=h["api"], receiver=h["receiver"], snippet=h["snippet"], missing_check=missing_check(rule),
                reason=h["reason"]))
    result.candidates.sort(key=lambda c: (c.cve_id, c.file, c.line))
    for r in result.rules:
        r["candidates"] = sum(1 for c in result.candidates if c.rule_id == r["rule_id"])
        r["tree_hits"] = r["candidates"]
        r["noisy"] = max_tree_hits is not None and r["candidates"] > max_tree_hits
    noisy = {r["rule_id"] for r in result.rules if r["noisy"]}
    if noisy and not allow_noisy:
        result.candidates = [c for c in result.candidates if c.rule_id not in noisy]
        for r in list(result.rules):
            if r["rule_id"] in noisy:
                result.rules.remove(r)
                result.excluded.append({"cve": r["cve"], "reason": "NOISY_TREE",
                                        "detail": f"스캔 경로 안 후보 {r['tree_hits']}건 > 노이즈 예산 {max_tree_hits}"})
    return result


def candidate_id(cve_id: str, rule_id: str, file: str, method: str, line: int, api: str) -> str:
    """같은 줄에 호출이 둘 이상이어도 겹치지 않는 안정적 ID (#60 리뷰 4). 앞은 사람이 읽는 CVE."""
    digest = hashlib.sha1(f"{rule_id}|{file}|{method}|{line}|{api}".encode("utf-8")).hexdigest()[:12]
    return f"{cve_id}:{digest}"


def missing_text(check: dict[str, Any]) -> str:
    """대시보드 "누락 Guard" 열에 쓰는 한 줄."""
    if check.get("kind") == "guard":
        return ", ".join(check.get("guard_types") or check.get("guard_apis") or [])
    if check.get("kind") == "precondition":
        return "조건: " + ", ".join(check.get("predicate_apis") or [])
    safe = check.get("safe") or []
    return "안전 API: " + ", ".join(f"{s['name']}({s.get('argc', '')})" for s in safe)


def candidate_record(c: ScanCandidate, revision: str) -> dict[str, Any]:
    """schemas.Candidate 모양 (design.md §2): location·matched 는 CodeRef(side="aosp")."""
    ref = {"revision": revision, "patch_commit": "", "file": c.file, "side": "aosp",
           "start_line": c.line, "end_line": c.line, "snippet": c.snippet, "class": c.cls, "method": c.method}
    return {
        "id": c.id, "pattern_id": c.rule_id, "location": ref, "matched": {"sink": dict(ref)},
        "missing_guard": missing_text(c.missing_check), "score": 0.0, "label": "unreviewed", "public": False,
        # 스캔 근거 (M7·검토용)
        "cve_id": c.cve_id, "template_id": c.template_id, "api": c.api, "receiver": c.receiver,
        "missing_check": c.missing_check, "reason": c.reason, "review_status": c.review_status,
        "scan_snapshot": revision,
    }


def write_per_cve(result: ScanResult, output_root: Path) -> list[Path]:
    """CVE 별 ``<output_root>/<CVE>/candidates.json`` (schemas.CandidateSet 모양). 스캔한 CVE 는 후보 0건이어도 쓴다
    (대시보드가 "스캔 전" 과 "후보 없음" 을 구분할 수 있게)."""
    paths = []
    for r in result.rules:
        cands = [candidate_record(c, result.aosp_revision) for c in result.candidates if c.cve_id == r["cve"]]
        data = {"meta": {"stage": "M6", "schema_version": SCHEMA_VERSION, "generated_at": result.scanned_at},
                "cve_id": r["cve"], "aosp_revision": result.aosp_revision,
                "revision_matches": result.revision_matches, "rule": r, "candidates": cands}
        path = output_root / r["cve"] / ScanResult.ARTIFACT
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        paths.append(path)
    return paths


def write(result: ScanResult, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(result.to_dict(), indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return path


__all__ = ["scan", "write", "write_per_cve", "candidate_record", "ScanResult", "ScanCandidate", "key_names", "scan_files"]
