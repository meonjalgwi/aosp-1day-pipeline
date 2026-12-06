"""M10 대시보드 데이터 로더.

대시보드가 읽는 파일은 모두 이 모듈을 거친다. Streamlit 에 의존하지 않으므로
pytest 로 바로 확인할 수 있고, 화면 쪽(ui.py)에서 ``st.cache_data`` 로 감싼다.

읽는 위치 (#54 합의)
  dataset/cve_inventory.json, dataset/excluded_cases.json   CVE 목록·상태
  patterns/<CVE>.json                                       공식 취약 패턴 (#51)
  examples/output/<CVE>/rules/, validation_result.json      탐지 규칙·차분 검증
  sources/<CVE>/source.json, patch.diff                     패치 정보
  baselines/ground_truth.json                               기준선 정답 (초안)
  examples/output/<CVE>/…                                   아직 없는 산출물 (후보·보고서 등)

로컬 output/ (git 에 안 올라가는 각자 결과)은 기본으로 읽지 않는다. 사람마다 화면이 달라지지 않게
examples/output/ 만 읽고, 환경변수 AOSP1DAY_DASHBOARD_LOCAL_OUTPUT=1 로 명시적으로 켰을 때만
output/ 를 examples/output/ 보다 먼저 찾는다.

파일이 없으면 예외 대신 None 을 돌려주고, 화면이 "아직 생성되지 않음" 등을 표시한다.
JSON 안의 경로 값(rule_file 등)은 쓰지 않고 폴더 구조로 파일을 찾는다.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]

INVENTORY_FILE = Path("dataset/cve_inventory.json")
EXCLUDED_FILE = Path("dataset/excluded_cases.json")
GROUND_TRUTH_FILE = Path("baselines/ground_truth.json")
PATTERNS_DIR = Path("patterns")
SOURCES_DIR = Path("sources")
EXAMPLES_OUTPUT_DIR = Path("examples/output")
OUTPUT_DIR = Path("output")

LOCAL_OUTPUT_ENV = "AOSP1DAY_DASHBOARD_LOCAL_OUTPUT"

STATUS_ORDER = ("READY", "NEEDS_WORK", "HISTORICAL", "EXCLUDED")

# 패턴 유형 → (화면에 쓰는 역할 이름, vuln_pattern 키) 목록 (final-demo §1)
# Source·Guard·Sink 는 영어 그대로, 나머지는 한국어 이름. 데이터 키(두 번째 값)는 바꾸지 않는다.
PATTERN_ROLES: dict[str, tuple[tuple[str, str], ...]] = {
    "GUARD_ADDITION": (("Source", "source"), ("Guard", "guard"), ("Sink", "sink")),
    "PRECONDITION_ADDITION": (("추가된 조건", "precondition"), ("대상 API", "target_api")),
    "API_REPLACEMENT": (("위험 API", "unsafe_api"), ("안전 API", "safe_api")),
}

# 역할별 줄 번호 기준: 그 코드가 실제로 있는 쪽 파일의 줄 (aosp1day/analysis/extractor.py, main edd3b33)
#   guard        = after 메서드에서 찾은 추가 guard (272·275행 → 454행 line)
#   precondition = after 메서드의 추가 조건 (254·255행 → 462행 line)
#   sink·target_api = after 메서드에서 찾은 sink 후보 (298·301행 → 445행 line)
#   unsafe_api   = 지워진 호출의 줄 before_line (470행, 549행 r.line)
#   safe_api     = 추가된 호출의 줄 after_line (474행)
#   source       = 줄 번호 없음 (파라미터 후보만) → 표에 넣지 않음
#   evidence     = 각 항목의 side 값을 그대로 따름 (458·464·476행 side="after")
# tests/test_dashboard_data.py 가 실제 sources/<CVE>/before·after 의 그 줄과 대조한다.
LINE_SIDE: dict[str, str] = {
    "guard": "after",
    "sink": "after",
    "precondition": "after",
    "target_api": "after",
    "unsafe_api": "before",
    "safe_api": "after",
}
SIDE_TEXT = {"before": "패치 전", "after": "패치 후"}


def line_basis(side: str | None) -> str:
    """'줄 번호: 패치 전/후 코드 기준'. 모르는 값이면 빈 문자열."""
    text = SIDE_TEXT.get(side or "")
    return f"줄 번호: {text} 코드 기준" if text else ""


def _root(root: Path | None) -> Path:
    return Path(root) if root is not None else REPO_ROOT


def _read_json(path: Path) -> Any | None:
    if not path.is_file():
        return None
    return json.loads(path.read_text(encoding="utf-8"))


def _read_text(path: Path) -> str | None:
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8", errors="replace")


# --------------------------------------------------------------------------- CVE 목록


@dataclass
class StatusEntry:
    """한 파일에 적힌 CVE 상태."""

    source_file: str          # "cve_inventory.json" | "excluded_cases.json"
    status: str               # READY | NEEDS_WORK | HISTORICAL | EXCLUDED
    reason: str = ""          # exclude_reason 코드 (예: NATIVE_CODE)
    reason_text: str = ""     # reason_codes 설명 (예: C/C++ 네이티브 수정)
    detail: str = ""          # 사람이 쓴 설명 (inventory notes / excluded detail)
    scope: str = ""           # excluded scope (부분 제외 범위 등, 있는 경우만)


@dataclass
class CveEntry:
    cve_id: str
    statuses: list[StatusEntry] = field(default_factory=list)
    pattern_type: str = ""
    bulletin: str = ""
    repository: str = ""
    commit: str = ""
    parent_commit: str = ""
    changed_files: list[str] = field(default_factory=list)
    role: str = ""
    subject: str = ""
    guard_type: str = ""
    changed_methods: list[str] = field(default_factory=list)
    advisory: dict = field(default_factory=dict)
    # PR #57 의 공지 메타데이터 (cases[].advisory). merge 전에는 비어 있다.

    @property
    def severity(self) -> str:
        return self.advisory.get("severity", "")

    @property
    def affected_versions(self) -> list[str]:
        return list(self.advisory.get("affected_versions", []) or [])

    @property
    def component(self) -> str:
        return self.advisory.get("component", "")

    @property
    def advisory_bulletin(self) -> str:
        return self.advisory.get("bulletin", "")

    @property
    def advisory_type(self) -> str:
        """ASB 공지 표의 취약점 종류 (예: EoP, ID)."""
        return self.advisory.get("type", "")

    @property
    def conflict(self) -> bool:
        """두 파일에 서로 다른 상태로 적혀 있으면 True. 하나를 임의로 고르지 않는다."""
        return len({s.status for s in self.statuses}) > 1

    @property
    def status_values(self) -> list[str]:
        return [s.status for s in self.statuses]

    @property
    def status_label(self) -> str:
        return " / ".join(dict.fromkeys(self.status_values))

    @property
    def exclusions(self) -> list[StatusEntry]:
        """excluded_cases.json 에 적힌 기록 (없으면 빈 목록)."""
        return [s for s in self.statuses if s.source_file == EXCLUDED_FILE.name]


def load_cve_list(root: Path | None = None) -> list[CveEntry]:
    """inventory 와 excluded 를 합친 CVE 목록. 상태 순서 → CVE ID 순으로 정렬.

    CVE 하나당 한 줄. 두 파일에 다 있는 CVE(예: CVE-2025-48549)는 한 줄에 상태 둘을 담고 conflict=True.
    """
    base = _root(root)
    entries: dict[str, CveEntry] = {}

    inventory = _read_json(base / INVENTORY_FILE) or {}
    for case in inventory.get("cases", []):
        patch = case.get("patch", {})
        cve = patch.get("cve", "")
        if not cve:
            continue
        entry = entries.setdefault(cve, CveEntry(cve_id=cve))
        entry.statuses.append(
            StatusEntry(
                source_file=INVENTORY_FILE.name,
                status=patch.get("support_status", ""),
                reason=patch.get("exclude_reason", ""),
                detail=case.get("notes", ""),
            )
        )
        entry.pattern_type = case.get("pattern_type", "")
        entry.bulletin = case.get("bulletin", "")
        entry.repository = patch.get("repository", "")
        entry.commit = patch.get("commit", "")
        entry.parent_commit = patch.get("parent_commit", "") or ""
        entry.changed_files = list(patch.get("changed_files", []) or [])
        entry.role = case.get("role", "")
        entry.subject = case.get("commit_subject", "")
        entry.guard_type = case.get("guard_type", "") or ""
        entry.changed_methods = list(case.get("changed_methods", []) or [])
        entry.advisory = dict(case.get("advisory", {}) or {})

    excluded = _read_json(base / EXCLUDED_FILE) or {}
    reason_codes = excluded.get("reason_codes", {})
    for case in excluded.get("cases", []):
        cve = case.get("cve", "")
        if not cve:
            continue
        entry = entries.setdefault(cve, CveEntry(cve_id=cve))
        reason = case.get("exclude_reason", "")
        entry.statuses.append(
            StatusEntry(
                source_file=EXCLUDED_FILE.name,
                status=case.get("support_status", "EXCLUDED"),
                reason=reason,
                reason_text=reason_codes.get(reason, ""),
                detail=case.get("detail", ""),
                scope=case.get("scope", ""),
            )
        )
        entry.repository = entry.repository or case.get("repository", "")
        entry.commit = entry.commit or case.get("commit", "")

    def sort_key(e: CveEntry) -> tuple[int, str]:
        first = e.statuses[0].status if e.statuses else ""
        rank = STATUS_ORDER.index(first) if first in STATUS_ORDER else len(STATUS_ORDER)
        return rank, e.cve_id

    return sorted(entries.values(), key=sort_key)


def status_counts(entries: list[CveEntry]) -> dict[str, int]:
    """상태별 CVE 수. 상태가 둘인 CVE 는 각 상태에 한 번씩 센다 (합계가 CVE 수보다 클 수 있음)."""
    counts = {s: 0 for s in STATUS_ORDER}
    for e in entries:
        for status in dict.fromkeys(e.status_values):
            counts[status] = counts.get(status, 0) + 1
    return counts


# --------------------------------------------------------------------------- 취약 패턴


def load_pattern(cve_id: str, root: Path | None = None) -> dict | None:
    return _read_json(_root(root) / PATTERNS_DIR / f"{cve_id}.json")


@dataclass
class PatternRole:
    name: str                 # 화면 이름: Source / Guard / Sink / 추가된 조건 / 대상 API / 위험 API / 안전 API
    key: str                  # vuln_pattern 키
    items: list[dict] = field(default_factory=list)


def pattern_roles(pattern: dict | None) -> tuple[str, list[PatternRole] | None]:
    """패턴 유형과 역할 카드 목록. 지원하지 않는 유형이면 roles 가 None."""
    if not pattern:
        return "", None
    vp = pattern.get("vuln_pattern", {}) or {}
    ptype = vp.get("pattern_type", "")
    spec = PATTERN_ROLES.get(ptype)
    if spec is None:
        return ptype, None
    roles: list[PatternRole] = []
    for name, key in spec:
        roles.append(PatternRole(name=name, key=key, items=_role_items(key, vp.get(key))))
    return ptype, roles


def _role_items(key: str, value: Any) -> list[dict]:
    """역할 값을 화면용 항목 목록으로 맞춘다 (리스트·dict·None 섞임)."""
    if value is None:
        return []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    if not isinstance(value, dict):
        return [{"text": str(value)}]
    if key == "source":
        # {"status": "candidate", "candidates": [...]} 또는 {"kind", "detail", "locations"}
        items = value.get("candidates") or value.get("locations") or []
        extra = {k: v for k, v in value.items() if k not in ("candidates", "locations")}
        return [{**extra, **i} for i in items if isinstance(i, dict)] or [extra]
    if key == "guard":
        # {"types": [...], "apis": [...], "locations": [...]}
        locations = [i for i in value.get("locations", []) if isinstance(i, dict)]
        types = value.get("types", [])
        apis = value.get("apis", [])
        if locations:
            return [{"types": types, "apis": apis, **loc} for loc in locations]
        return [{"types": types, "apis": apis}]
    return [value]


# --------------------------------------------------------------------------- 탐지 규칙


@dataclass
class OtherHitsCheck:
    """③ 패치 후 다른 위치 탐지 수 ≤ 상한.

    상한(max_other_hits)이 null 이면 팀이 N 을 아직 정하지 않은 것(docs/design.md 차분 검증 N값)이므로
    통과로 단정하지 않고 state="no_limit" 으로 넘긴다.
    """

    count: int
    limit: int | None

    @property
    def state(self) -> str:
        if self.limit is None:
            return "no_limit"
        return "within" if self.count <= self.limit else "over"

    @property
    def label(self) -> str:
        """③ 값: 'N건'. 상한은 limit_label 로 따로 표시."""
        return f"{self.count}건"

    @property
    def limit_label(self) -> str:
        if self.limit is None:
            return "허용 상한: 미정"
        return f"허용 상한: {self.limit}건"


@dataclass
class RuleFile:
    name: str
    kind: str                 # "scm" | "json"
    text: str


@dataclass
class RuleResult:
    cve_id: str
    status: str               # PASS | WARN | FAIL
    reason: str
    rule_id: str
    template_id: str
    before_target_hits: int   # ① 패치 전 탐지
    after_target_hits: int    # ② 패치 후 미탐지 → 0 이어야 통과
    other: OtherHitsCheck     # ③ 패치 후 다른 위치 탐지
    before_hits: list[dict]   # 줄 번호 = 패치 전 코드
    after_hits: list[dict]    # 줄 번호 = 패치 후 코드
    expected_target_ids: list[str]
    rule_files: list[RuleFile]
    raw: dict                 # validation_result.json 원문 (원본 JSON 탭 표시용)
    before_matched_target_ids: list[str] = field(default_factory=list)
    after_matched_target_ids: list[str] = field(default_factory=list)
    analysis_scope: str = ""                 # 분석 한계: 값 그대로
    path_sensitive: bool | None = None
    caller_guard_checked: bool | None = None

    @property
    def before_detected(self) -> bool:
        return self.before_target_hits > 0

    @property
    def after_clean(self) -> bool:
        return self.after_target_hits == 0


def load_rule_result(
    cve_id: str, root: Path | None = None, local_output: bool | None = None
) -> RuleResult | None:
    """<산출물 폴더>/<CVE>/ 의 rules/ 와 validation_result.json. 없으면 None.

    폴더 순서는 다른 로더와 같다 (_artifact_dirs): 기본은 examples/output/ 만,
    환경변수를 켜면 output/ 을 먼저 찾는다. validation_result.json 이 있는 첫 폴더를 쓴다.
    """
    base = _root(root)
    folder = raw = None
    for d in _artifact_dirs(local_output):
        raw = _read_json(base / d / cve_id / "validation_result.json")
        if raw is not None:
            folder = base / d / cve_id
            break
    if raw is None or folder is None:
        return None
    before = raw.get("before", {}) or {}
    after = raw.get("after", {}) or {}
    rules_dir = folder / "rules"
    rule_files: list[RuleFile] = []
    if rules_dir.is_dir():
        for path in sorted(rules_dir.iterdir()):
            if path.suffix in (".scm", ".json") and path.is_file():
                rule_files.append(
                    RuleFile(name=path.name, kind=path.suffix[1:], text=path.read_text(encoding="utf-8"))
                )
    return RuleResult(
        cve_id=raw.get("cve_id", cve_id),
        status=raw.get("status", ""),
        reason=raw.get("reason", ""),
        rule_id=raw.get("rule_id", ""),
        template_id=raw.get("template_id", ""),
        before_target_hits=int(before.get("target_hits", 0)),
        after_target_hits=int(after.get("target_hits", 0)),
        other=OtherHitsCheck(count=int(after.get("other_hits", 0)), limit=raw.get("max_other_hits")),
        before_hits=list(before.get("hits", [])),
        after_hits=list(after.get("hits", [])),
        expected_target_ids=list(raw.get("expected_target_ids", [])),
        rule_files=rule_files,
        raw=raw,
        before_matched_target_ids=list(before.get("matched_target_ids", []) or []),
        after_matched_target_ids=list(after.get("matched_target_ids", []) or []),
        analysis_scope=raw.get("analysis_scope", "") or "",
        path_sensitive=raw.get("path_sensitive"),
        caller_guard_checked=raw.get("caller_guard_checked"),
    )


# --------------------------------------------------------------------------- 기준선 정답 일치


@dataclass
class BaselineMatch:
    matched: int
    total: int
    is_draft: bool            # ground_truth.json status 가 agreed 가 아니면 True
    per_cve: dict[str, bool | None] = field(default_factory=dict)   # None = 규칙 결과 없음

    @property
    def label(self) -> str:
        text = f"기준선 정답 일치 {self.matched}/{self.total}"
        return f"{text} · 정답 초안(draft)" if self.is_draft else text


def baseline_match(root: Path | None = None) -> BaselineMatch | None:
    """기준선 정답 일치 수.

    tests/test_ruleengine.py::test_baseline_detection_locations_match_ground_truth 와 같은 기준:
    before.hits 중 target_id 가 있는 것의 (file, method, line) 집합이 ground_truth 의
    manual.detection_locations.before_hits 의 (file, method, sink_line) 집합과 같고,
    after.target_hits == 0 이면 일치.
    """
    base = _root(root)
    truth = _read_json(base / GROUND_TRUTH_FILE)
    if truth is None:
        return None
    per_cve: dict[str, bool | None] = {}
    for case in truth.get("cases", []):
        cve = case.get("patch", {}).get("cve", "")
        result = load_rule_result(cve, root=base)
        if result is None:
            per_cve[cve] = None
            continue
        expected = {
            (e["file"], e["method"], e["sink_line"])
            for e in case.get("manual", {}).get("detection_locations", {}).get("before_hits", [])
        }
        actual = {(h["file"], h["method"], h["line"]) for h in result.before_hits if h.get("target_id")}
        per_cve[cve] = actual == expected and result.after_target_hits == 0
    return BaselineMatch(
        matched=sum(1 for v in per_cve.values() if v),
        total=len(per_cve),
        is_draft=truth.get("status") != "agreed",
        per_cve=per_cve,
    )


# --------------------------------------------------------------------------- 패치 정보


@dataclass
class SourceInfo:
    cve_id: str
    meta: dict                # source.json
    diff: str | None          # patch.diff
    folder: Path

    def snippet(self, side: str, file: str, line: int, context: int = 4) -> tuple[int, str] | None:
        """before/after 파일의 line 앞뒤 context 줄. (시작 줄 번호, 텍스트) 또는 None."""
        for changed in self.meta.get("changed_files", []):
            if changed.get("path") != file:
                continue
            rel = changed.get(side)
            if not rel:
                return None
            text = _read_text(self.folder / rel)
            if text is None:
                return None
            lines = text.splitlines()
            start = max(1, line - context)
            end = min(len(lines), line + context)
            return start, "\n".join(lines[start - 1 : end])
        return None


def load_patch_diff(cve_id: str, root: Path | None = None) -> str | None:
    """sources/<CVE>/patch.diff 원문 그대로 (git diff <parent> <commit>). READY CVE 에만 있고, 없으면 None."""
    path = _root(root) / SOURCES_DIR / cve_id / "patch.diff"
    if not path.is_file():
        return None
    return path.read_text(encoding="utf-8")


def load_source(cve_id: str, root: Path | None = None) -> SourceInfo | None:
    folder = _root(root) / SOURCES_DIR / cve_id
    meta = _read_json(folder / "source.json")
    if meta is None:
        return None
    diff_name = meta.get("diff") or "patch.diff"
    return SourceInfo(cve_id=cve_id, meta=meta, diff=_read_text(folder / diff_name), folder=folder)


# --------------------------------------------------------------------------- 아직 없는 산출물

# M1~M4·M6·M7·M9 산출물 (design.md §1). 생성 전이면 None.
OPTIONAL_ARTIFACTS = (
    "cve.json",
    "patch_analysis.json",
    "call_path.json",
    "root_cause.json",
    "candidates.json",
    "ranked_candidates.json",
    "report.json",
    "report.md",
    "report.html",
)


def local_output_enabled() -> bool:
    """환경변수로 로컬 output/ 읽기를 켰는지."""
    return os.environ.get(LOCAL_OUTPUT_ENV, "").strip().lower() in ("1", "true", "yes", "on")


def _artifact_dirs(local_output: bool | None) -> tuple[Path, ...]:
    """산출물을 찾을 폴더 순서. 기본은 examples/output/ 만."""
    use_local = local_output_enabled() if local_output is None else local_output
    return (OUTPUT_DIR, EXAMPLES_OUTPUT_DIR) if use_local else (EXAMPLES_OUTPUT_DIR,)


def find_optional(
    cve_id: str, name: str, root: Path | None = None, local_output: bool | None = None
) -> Path | None:
    """examples/output/<CVE>/name 경로. 없으면 None.

    local_output=True (또는 환경변수 AOSP1DAY_DASHBOARD_LOCAL_OUTPUT=1) 이면 output/<CVE>/name 을 먼저 찾는다.
    """
    base = _root(root)
    for folder in _artifact_dirs(local_output):
        path = base / folder / cve_id / name
        if path.is_file():
            return path
    return None


def load_optional(
    cve_id: str, name: str, root: Path | None = None, local_output: bool | None = None
) -> Any | None:
    """JSON 이면 파싱한 값, 그 밖(.md/.html)은 문자열. 없으면 None."""
    path = find_optional(cve_id, name, root, local_output)
    if path is None:
        return None
    if path.suffix == ".json":
        return json.loads(path.read_text(encoding="utf-8"))
    return path.read_text(encoding="utf-8", errors="replace")


def load_eval(root: Path | None = None, local_output: bool | None = None) -> dict | None:
    """M11 examples/output/eval.json (로컬 output/ 를 켜면 output/eval.json 먼저). 평가 전이면 None."""
    base = _root(root)
    for folder in _artifact_dirs(local_output):
        data = _read_json(base / folder / "eval.json")
        if data is not None:
            return data
    return None


def candidate_list(data: Any) -> list[dict] | None:
    """CandidateSet / RankedCandidates(schemas.py) 의 ``candidates`` 목록. 파일이 없으면 None (= 스캔 전)."""
    if data is None:
        return None
    items = data.get("candidates", []) if isinstance(data, dict) else []
    return [c for c in items if isinstance(c, dict)]


def load_candidates(
    cve_id: str, root: Path | None = None, local_output: bool | None = None
) -> list[dict] | None:
    """ranked_candidates.json(M7) 우선, 없으면 candidates.json(M6). 둘 다 없으면 None."""
    for name in ("ranked_candidates.json", "candidates.json"):
        data = load_optional(cve_id, name, root, local_output)
        if data is not None:
            return candidate_list(data)
    return None


@dataclass
class LabelProgress:
    labeled: int
    total: int

    @property
    def ratio(self) -> float:
        return self.labeled / self.total if self.total else 0.0


def label_progress(candidates: list[dict] | None) -> LabelProgress | None:
    """판정 진행률: Candidate.label 이 unreviewed 가 아닌 비율. 스캔 전이면 None."""
    if candidates is None:
        return None
    labeled = sum(1 for c in candidates if c.get("label", "unreviewed") != "unreviewed")
    return LabelProgress(labeled=labeled, total=len(candidates))


# --------------------------------------------------------------------------- 기준 공지


def bulletin_note(entry: CveEntry) -> str | None:
    """인벤토리 bulletin 과 advisory.bulletin(PR #57)이 다를 때 ⓘ 에 넣을 설명. 같거나 한쪽이 없으면 None.

    화면의 '기준 공지' 칸은 인벤토리 bulletin 을 쓰고, 다르면 이 설명을 ⓘ 로 붙인다.
    TODO(#57): retro_cutoff_at 같은 회고 기준 필드가 생기면 개요의 회고 검증 카드는
    bulletin 이 아니라 그 필드를 쓴다 (이 함수는 '기준 공지' 표시용으로만 남긴다).
    """
    inv = entry.bulletin
    adv = entry.advisory_bulletin
    if not inv or not adv or adv.startswith(inv):
        return None
    return (
        f"- 인벤토리 bulletin: **{inv}** — CVE 레코드(NVD) 기준\n"
        f"- advisory.bulletin: **{adv}** — ASB 공지 표 기준\n\n"
        "회고 검증 기준 날짜는 PR #57 에서 정리 중"
    )
