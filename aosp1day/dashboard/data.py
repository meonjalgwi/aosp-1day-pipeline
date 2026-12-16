"""M10 대시보드 데이터 로더.

대시보드가 읽는 파일은 모두 이 모듈을 거친다. Streamlit 에 의존하지 않으므로
pytest 로 바로 확인할 수 있고, 화면 쪽(ui.py)에서 ``st.cache_data`` 로 감싼다.

읽는 위치 (#54 합의)
  dataset/cve_inventory.json, dataset/excluded_cases.json   CVE 목록·상태
  patterns/<CVE>.json                                       공식 취약 패턴 (#51)
  examples/output/<CVE>/rules/, validation_result.json      탐지 규칙·차분 검증
  sources/<CVE>/source.json, patch.diff                     패치 정보
  baselines/ground_truth.json                               기준선 정답 (초안)
  examples/output/<CVE>/candidates.json, examples/output/labels.json   후보·라벨 (#79 L5 마스킹본)
  examples/output/report/report_public.*                    M9 공개용 보고서 (CVE 전체를 묶은 한 파일)
  examples/output/evaluation/evaluation.json                후보 평가 (scripts/evaluate_candidates.py)
  evaluation/<retro|reach|baseline|candidate-labeling>/     팀원 PR 평가 집계 (#81·#65·#71·#83)
  examples/output/<CVE>/latest_check.json                   최신 Android 패치 반영 판정 (scripts/check_latest_patch.py)
  dataset/aosp_target.md                                    스캔 대상 브랜치·커밋 (표의 값만 읽음)

로컬 output/ (git 에 안 올라가는 각자 결과)은 기본으로 읽지 않는다. 사람마다 화면이 달라지지 않게
examples/output/ 만 읽고, 환경변수 AOSP1DAY_DASHBOARD_LOCAL_OUTPUT=1 로 명시적으로 켰을 때만
output/ 를 examples/output/ 보다 먼저 찾는다.

파일이 없으면 예외 대신 None 을 돌려주고, 화면이 "아직 생성되지 않음" 등을 표시한다.
JSON 안의 경로 값(rule_file 등)은 쓰지 않고 폴더 구조로 파일을 찾는다.
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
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
    # inventory 보류 사유 (code, 설명). case 에 hold_reasons 키가 없으면 None, 있으면 그 값 그대로
    hold_reasons: list[tuple[str, str]] | None = None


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
    # 공지 메타데이터 (cases[].advisory, PR #57). advisory 가 없는 case 는 비어 있다.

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
    hold_codes = inventory.get("hold_reason_codes", {}) or {}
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
                hold_reasons=_hold_reasons(case, hold_codes),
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


def _hold_reasons(case: dict, codes: dict) -> list[tuple[str, str]] | None:
    """case["hold_reasons"](PR #57: 코드 문자열 목록)을 (코드, hold_reason_codes 설명) 으로. 키가 없으면 None."""
    if "hold_reasons" not in case:
        return None
    value = case.get("hold_reasons")
    items = value if isinstance(value, list) else ([value] if value else [])
    return [(str(code), str(codes.get(code, "")) if isinstance(codes, dict) else "") for code in items]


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


# --------------------------------------------------------------------------- 처리 상태와 이유
# final-demo §2: 처리하지 못하는 패치를 조용히 틀리지 않고 이유와 함께 걸러낸다.
# #54 본문: CVE 목록은 inventory·excluded 를 합쳐 사유와 함께 표시.
# 판정은 파일 존재와 inventory/excluded 의 실제 값만 쓴다.

REPRESENTATIVE_TEXT = "대표 결과"
OUTSIDE_SET_TEXT = "대표 결과 세트 밖"   # 근거: PR #57 Q1 합의 (대표 결과 세트는 5건 유지, 예: CVE-2025-0086)
HOLD_PENDING_TEXT = "보류 사유 기록 없음"   # NEEDS_WORK 인데 case 에 hold_reasons 키가 없을 때
HISTORICAL_TEXT = "범위(2023~2025) 밖 참고용"


@dataclass
class ProcessingReason:
    status: str               # READY | NEEDS_WORK | HISTORICAL | EXCLUDED
    text: str                 # 화면 문구 (코드 + 설명. 다른 페이지의 '결과 없음' 안내에 씀)
    short: str = ""           # 코드만 (개요 상단 한 줄). 설명이 따로 없는 상태는 text 와 같음
    help: str = ""            # short 에서 뺀 설명 (ⓘ 도움말). 없으면 ""


@dataclass
class Processing:
    cve_id: str
    representative: bool      # patterns/<CVE>.json 과 examples/output/<CVE>/ 가 모두 있음
    reasons: list[ProcessingReason] = field(default_factory=list)   # 대표 결과가 아닐 때의 이유 (상태별)

    @property
    def text(self) -> str:
        if self.representative:
            return REPRESENTATIVE_TEXT
        return " / ".join(r.text for r in self.reasons) or "–"

    def text_without(self, status: str) -> str:
        """특정 상태의 이유를 뺀 문구 (예: 개요에서 제외 상자와 겹치지 않게). 남는 것이 없으면 ''."""
        if self.representative:
            return REPRESENTATIVE_TEXT
        return " / ".join(r.text for r in self.reasons if r.status != status)

    def short_without(self, status: str) -> tuple[str, str]:
        """text_without 의 짧은 판: (코드만 쓴 문구, ⓘ 설명). 개요 상단 한 줄이 탭 높이를 넘지 않게 (Step 2 (가))."""
        if self.representative:
            return REPRESENTATIVE_TEXT, ""
        rest = [r for r in self.reasons if r.status != status]
        return " / ".join(r.short or r.text for r in rest), "\n".join(r.help for r in rest if r.help)


def _code_help(items: list[tuple[str, str]]) -> str:
    """(코드, 설명) 목록 → ⓘ 용 markdown 목록. 설명이 없는 코드는 코드만."""
    return "\n".join(f"- **{c}**: {t}" if t else f"- **{c}**" for c, t in items)


def _reason_parts(s: StatusEntry) -> tuple[str, str, str]:
    """(긴 문구, 코드만 쓴 문구, ⓘ 설명). 설명이 따로 없는 상태는 긴 문구 = 짧은 문구, 설명 ''."""
    text = _reason_text(s)
    if s.status == "NEEDS_WORK" and s.hold_reasons:
        return text, "보류 — " + " · ".join(c for c, _ in s.hold_reasons), _code_help(s.hold_reasons)
    if s.status == "EXCLUDED" and s.reason:
        help_text = _code_help([(s.reason, s.reason_text)]) + (f"\n\n{s.detail}" if s.detail else "")
        return text, f"제외 — {s.reason}", help_text
    return text, text, ""


def _reason_text(s: StatusEntry) -> str:
    if s.status == "READY":
        return OUTSIDE_SET_TEXT
    if s.status == "NEEDS_WORK":
        if s.hold_reasons is None:
            return f"보류 — {HOLD_PENDING_TEXT}"
        codes = ", ".join(f"{c} ({t})" if t else c for c, t in s.hold_reasons)
        return f"보류 — {codes or 'hold_reasons 비어 있음'}"
    if s.status == "HISTORICAL":
        return HISTORICAL_TEXT
    if s.status == "EXCLUDED":
        reason = f"{s.reason} ({s.reason_text})" if s.reason_text else (s.reason or "–")
        return f"제외 — {reason}" + (f" · {s.detail}" if s.detail else "")
    return s.status or "–"


def processing_status(entry: CveEntry, root: Path | None = None) -> Processing:
    """CVE 하나의 처리 상태와 이유. 상태가 두 개인 CVE(48549 등)는 이유를 모두 담는다."""
    base = _root(root)
    representative = (base / PATTERNS_DIR / f"{entry.cve_id}.json").is_file() and (
        base / EXAMPLES_OUTPUT_DIR / entry.cve_id
    ).is_dir()
    reasons: list[ProcessingReason] = []
    if not representative:
        seen: set[tuple[str, str]] = set()
        for s in entry.statuses:
            text, short, help_text = _reason_parts(s)
            if (s.status, text) not in seen:
                seen.add((s.status, text))
                reasons.append(ProcessingReason(s.status, text, short, help_text))
    return Processing(cve_id=entry.cve_id, representative=representative, reasons=reasons)


@dataclass
class ReasonCount:
    code: str
    text: str                 # reason_codes / hold_reason_codes 설명 (없으면 "")
    count: int                # 기록 수 (dataset/type_coverage.md 방식)
    notes: list[str] = field(default_factory=list)   # 예: 부분 제외 scope


@dataclass
class ScopeReasons:
    """범위 밖 사유별 건수 (final-demo §2 보고서 '한계', design.md §11 scope_report). 전체 CVE 기준.

    excluded: excluded_cases.json 기록 수 (exclude_reason 별).
    hold    : inventory hold_reasons 코드별 기록 수. 어느 case 에도 키가 없으면 None.
    두 표를 더한 합계는 내지 않는다 (48549 처럼 두 파일에 다 있는 CVE 가 있음).
    """

    excluded: list[ReasonCount]
    hold: list[ReasonCount] | None


def _count_reasons(items: list[tuple[str, str, str]]) -> list[ReasonCount]:
    """(code, text, note) 목록 → 코드별 기록 수. 많은 순, 같으면 코드 순."""
    out: dict[str, ReasonCount] = {}
    for code, text, note in items:
        rc = out.setdefault(code, ReasonCount(code=code, text=text, count=0))
        rc.count += 1
        if note:
            rc.notes.append(note)
    return sorted(out.values(), key=lambda r: (-r.count, r.code))


def scope_reasons(root: Path | None = None) -> ScopeReasons:
    """load_cve_list 와 같은 읽기(StatusEntry)를 재사용."""
    excluded: list[tuple[str, str, str]] = []
    hold: list[tuple[str, str, str]] = []
    any_hold_key = False
    for e in load_cve_list(root):
        for s in e.statuses:
            if s.source_file == EXCLUDED_FILE.name:
                note = f"{e.cve_id}: {s.scope}" if s.scope else ""
                excluded.append((s.reason or "–", s.reason_text, note))
            elif s.hold_reasons is not None:
                any_hold_key = True
                hold += [(code, text, "") for code, text in s.hold_reasons]
    return ScopeReasons(excluded=_count_reasons(excluded), hold=_count_reasons(hold) if any_hold_key else None)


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


# --------------------------------------------------------------------------- CVE 별 산출물 (있을 때만)

# M1~M4·M6·M7·M9 산출물 (design.md §1). 지금 커밋된 것은 candidates.json(대표 5건)뿐이고,
# cve.json·patch_analysis.json·call_path.json·root_cause.json·ranked_candidates.json·report.* 는 생성 전이라 None.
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


REPORT_FILES = ("report.md", "report.json", "report.html")   # M9 (design.md §10)
REPORT_MIME = {"report.md": "text/markdown", "report.json": "application/json", "report.html": "text/html",
               "report_public.md": "text/markdown", "report_public.json": "application/json"}
# CVE 별 report.* 는 M9 가 CVE 별로 쓸 때만 있다. 공개 모드(F-1006)는 아래 load_public_report 로 연결됨
# (examples/output/report/report_public.*, summary.public 이 true 일 때만 표시).


def report_files(cve_id: str, root: Path | None = None, local_output: bool | None = None) -> list[tuple[str, bytes]]:
    """있는 report.* 만 (이름, 바이트). 다운로드용이라 내용은 손대지 않는다."""
    out = []
    for name in REPORT_FILES:
        path = find_optional(cve_id, name, root, local_output)
        if path is not None:
            out.append((name, path.read_bytes()))
    return out


# M9 공개용 보고서 (aosp1day report-candidates --public --out-dir examples/output/report).
# CVE 전체를 묶은 한 파일. reporting.write() 는 --public 이면 report_public.md/json 으로 쓴다.
# report.json 의 summary.public 이 true 일 때만 화면에 보이고 내려받게 한다 (L5).
PUBLIC_REPORT_DIR = "report"
PUBLIC_REPORT_NAMES = (("report_public.md", "report_public.json"), ("report.md", "report.json"))
PUBLIC_REPORT_NOT_PUBLIC = "공개용 보고서 아님 (L5)"


@dataclass
class PublicReport:
    status: str                       # ok | missing | not_public
    md_name: str = ""
    json_name: str = ""
    markdown: str = ""
    cve_count: int | None = None      # report.json rules 수 (묶은 CVE 수)
    files: list[tuple[str, bytes]] = field(default_factory=list)   # 내려받기 (이름, 바이트) — ok 일 때만


def load_public_report(root: Path | None = None, local_output: bool | None = None) -> PublicReport:
    """<산출물 폴더>/report/ 의 M9 보고서. summary.public 이 true 가 아니면 내용은 넘기지 않는다."""
    base = _root(root)
    for d in _artifact_dirs(local_output):
        folder = base / d / PUBLIC_REPORT_DIR
        for md_name, json_name in PUBLIC_REPORT_NAMES:
            md_path, json_path = folder / md_name, folder / json_name
            if not md_path.is_file() and not json_path.is_file():
                continue
            rep = _read_json(json_path)
            public = isinstance(rep, dict) and (rep.get("summary") or {}).get("public") is True
            if not public or not md_path.is_file():
                return PublicReport(status="not_public", md_name=md_name, json_name=json_name)
            return PublicReport(
                status="ok", md_name=md_name, json_name=json_name,
                markdown=md_path.read_text(encoding="utf-8", errors="replace"),
                cve_count=len(rep.get("rules") or []) or None,
                files=[(md_name, md_path.read_bytes()), (json_name, json_path.read_bytes())],
            )
    return PublicReport(status="missing")


# eval.json(schemas.Evaluation) 은 evaluation/evaluation.json 이 없을 때만 쓰는 대체 경로 (지금 커밋된 eval.json 없음).
# Evaluation 에 있는 키만 화면에 쓴다. 회고 검증은 evaluation/retro(#81)로 연결됨, Vanir 비교는 미실시 (limitations.md L7).
EVAL_METRICS = ("analysis_accuracy", "detection_rate", "false_positive_rate", "time_saved")
EVAL_PER_CVE = ("cve_id", "method_match", "root_cause_match", "reproduced", "tool_minutes")


def load_eval(root: Path | None = None, local_output: bool | None = None) -> dict | None:
    """M11 examples/output/eval.json (로컬 output/ 를 켜면 output/eval.json 먼저). 평가 전이면 None."""
    base = _root(root)
    for folder in _artifact_dirs(local_output):
        data = _read_json(base / folder / "eval.json")
        if data is not None:
            return data
    return None


# --------------------------------------------------------------------------- 최신 Android 패치 반영 (D1·D2)
# 12/7 중간 발표 피드백 (#80). 판정은 scripts/check_latest_patch.py 가 만든 latest_check.json 을 그대로 쓴다.
# 미반영 의심은 위치·줄·원문을 화면에 내지 않는다 (docs/limitations.md L5).

LATEST_CHECK_FILE = "latest_check.json"
AOSP_TARGET_FILE = Path("dataset/aosp_target.md")
LATEST_SUSPECT = "미반영 의심"
CHECKED_IN_TEXT = {"same_method": "같은 메서드", "delegate_1hop": "위임된 메서드 (1단계)"}
LATEST_METHOD_HELP = (
    "확인 방법 (scripts/check_latest_patch.py, LLM 없음)\n"
    "1. 메서드 존재 — 패치가 바꾼 메서드가 스캔 대상 소스의 같은 파일에 있음\n"
    "2. 패치 코드 존재 — 패치가 추가한 코드가 그 메서드, 또는 그 메서드가 직접 부르는 같은 파일 메서드(1단계)에 있음\n"
    "3. 원래 위치 재탐지 0건 — 규칙 스캔 후보 중 원래 수정 메서드에 걸린 것이 없음"
)


@dataclass
class ScanTarget:
    branch: str               # aosp_target.md '실제 브랜치'
    commit: str               # aosp_target.md '커밋'

    @property
    def name(self) -> str:
        """'android17-qpr2-release' → 'Android 17'. 모양이 다르면 브랜치 이름 그대로."""
        m = re.match(r"android(\d+)", self.branch)
        return f"Android {m.group(1)}" if m else (self.branch or "최신 Android")


def load_scan_target(root: Path | None = None) -> ScanTarget | None:
    """dataset/aosp_target.md '고정 값' 표의 실제 브랜치·커밋. 파일이나 줄이 없으면 None."""
    text = _read_text(_root(root) / AOSP_TARGET_FILE)
    if text is None:
        return None
    branch = commit = ""
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 2:
            continue
        key = cells[0].replace("*", "")
        value = re.search(r"`([^`]+)`", cells[1])
        if key == "실제 브랜치" and value and not branch:
            branch = value.group(1)
        elif key == "커밋" and value and not commit:
            commit = value.group(1)
    return ScanTarget(branch, commit) if branch or commit else None


def _same_revision(a: str, b: str) -> bool:
    return bool(a) and bool(b) and (a.startswith(b) or b.startswith(a))


@dataclass
class ScanBasis:
    target: ScanTarget | None
    revision: str             # candidates.json aosp_revision ("" = 후보 파일 없음)
    warnings: list[str] = field(default_factory=list)

    @property
    def text(self) -> str:
        name = self.target.name if self.target else "–"
        branch = self.target.branch if self.target and self.target.branch else "–"
        rev = self.revision[:8] if self.revision else "–"
        return f"스캔 기준: {name} ({branch}@{rev})"


def scan_basis(cve_id: str | None = None, root: Path | None = None, local_output: bool | None = None) -> ScanBasis:
    """스캔 기준 표시. revision 은 candidates.json(선택한 CVE 것, 없으면 전체 candidates.json)의 aosp_revision,
    브랜치는 dataset/aosp_target.md. 서로 다르면 warnings 에 한 줄씩."""
    base = _root(root)
    target = load_scan_target(root)
    found: list[tuple[str, str]] = []   # (표시 이름, revision)
    if cve_id:
        per_cve = find_optional(cve_id, "candidates.json", root, local_output)
        if per_cve is not None:
            rev = (_read_json(per_cve) or {}).get("aosp_revision", "")
            found.append((f"{cve_id}/candidates.json", str(rev or "")))
    for d in _artifact_dirs(local_output):
        whole = _read_json(base / d / "candidates.json")
        if whole is not None:
            found.append(("candidates.json", str(whole.get("aosp_revision", "") or "")))
            break
    revision = next((r for _, r in found if r), "")
    warnings: list[str] = []
    revs = {r for _, r in found if r}
    if len(revs) > 1:
        warnings.append("candidates.json 끼리 aosp_revision 이 다름: " + ", ".join(f"{n} {r[:8]}" for n, r in found if r))
    if revision and target and target.commit and not _same_revision(revision, target.commit):
        warnings.append(f"candidates.json aosp_revision({revision[:8]}) 이 dataset/aosp_target.md 커밋"
                        f"({target.commit[:8]}) 과 다름")
    return ScanBasis(target=target, revision=revision, warnings=warnings)


def load_latest_check(cve_id: str, root: Path | None = None, local_output: bool | None = None) -> dict | None:
    """<산출물 폴더>/<CVE>/latest_check.json (_artifact_dirs 순서). 없으면 None."""
    base = _root(root)
    for d in _artifact_dirs(local_output):
        value = _read_json(base / d / cve_id / LATEST_CHECK_FILE)
        if value is not None:
            return value
    return None


def load_latest_checks(root: Path | None = None, local_output: bool | None = None) -> dict[str, dict]:
    """latest_check.json 이 있는 모든 CVE (CVE ID 순). 같은 CVE 는 _artifact_dirs 앞 폴더 우선."""
    base = _root(root)
    out: dict[str, dict] = {}
    for d in _artifact_dirs(local_output):
        folder = base / d
        if not folder.is_dir():
            continue
        for sub in folder.iterdir():
            if sub.is_dir() and sub.name not in out:
                value = _read_json(sub / LATEST_CHECK_FILE)
                if isinstance(value, dict):
                    out[sub.name] = value
    return dict(sorted(out.items()))


def _found_checks(check: dict) -> list[dict]:
    return [c for c in check.get("checks", []) or []
            if isinstance(c, dict) and isinstance(c.get("added_code"), dict) and c["added_code"].get("found") is not None]


def checked_in_text(check: dict) -> str:
    """판정 근거를 찾은 곳 (같은 메서드 / 위임된 메서드). 미반영 의심이면 '–' (L5)."""
    if check.get("verdict") == LATEST_SUSPECT:
        return "–"
    kinds = sorted({c["added_code"].get("checked_in") for c in _found_checks(check)} - {None})
    return ", ".join(CHECKED_IN_TEXT.get(k, k) for k in kinds) or "–"


SUSPECT_FP_HELP = (
    "자동 점검은 원래 패치가 추가한 코드 모양만 찾습니다. 그 모양은 없지만, "
    "이 CVE 규칙의 후보를 모두 사람이 확인해 fp 로 판정했습니다 (다른 검사가 이미 막음). "
    "그래서 L5 확인 대상이 아닙니다."
)


def suspect_all_fp(cve_id: str) -> int:
    """미반영 의심인 CVE 의 후보가 1건 이상이고 모두 fp 면 그 수, 아니면 0 (그때만 L5 문구를 바꾼다)."""
    if not cve_id:
        return 0
    counts = label_counts(load_candidates(cve_id), load_labels()) or {}
    n = sum(counts.values())
    return n if n and counts.get("fp", 0) == n else 0


def latest_summary(check: dict | None, target: ScanTarget | None) -> tuple[str, str]:
    """개요 한 줄과 ⓘ. (문구, 도움말 markdown)."""
    name = target.name if target else "최신 Android"
    if check is None:
        rev = target.commit[:8] if target and target.commit else "–"
        return f"{name} ({rev}): 확인 안 함 (대표 결과 5건만)", ""
    rev = str(check.get("aosp_revision", "") or "")[:8] or "–"
    head = f"{name} ({rev}): "
    verdict = str(check.get("verdict", "") or "–")
    if verdict == LATEST_SUSPECT:   # L5: 위치·줄·원문 없이
        n_fp = suspect_all_fp(str(check.get("cve_id", "") or ""))
        if n_fp:
            return head + f"원래 패치 코드 없음 · 후보 {n_fp}건 모두 fp (다른 검사로 막힘)", \
                LATEST_METHOD_HELP + "\n\n" + SUSPECT_FP_HELP
        return head + "미반영 의심 (L5, 팀 확인 중)", LATEST_METHOD_HELP
    found = _found_checks(check)
    text = head + verdict
    if found:
        text += " · 근거 " + ", ".join(
            f"{PurePosixPath(c.get('file', '')).name}:{c['added_code'].get('line', '–')}" for c in found)
        if any(c["added_code"].get("checked_in") == "delegate_1hop" for c in found):
            text += " · 위임된 메서드에서 확인"
    lines = [LATEST_METHOD_HELP, "", f"원래 위치 재탐지: {check.get('rule_hits_at_original', '–')}건", "", "checks"]
    for c in check.get("checks", []) or []:
        if not isinstance(c, dict):
            continue
        item = f"- `{c.get('file', '')}` · {c.get('method', '')} — 메서드 {'있음' if c.get('method_found') else '없음'}" \
               f" · source {c.get('source', '–')}"
        added = c.get("added_code")
        if isinstance(added, dict):
            where = CHECKED_IN_TEXT.get(added.get("checked_in"), "")
            if added.get("found") is not None:
                item += f" · 패치 코드 `{added.get('expected', '')}` → {added.get('line', '–')}줄 ({where})"
                if added.get("delegate"):
                    item += f" {added['delegate']}"
            else:
                item += f" · 패치 코드 `{added.get('expected', '')}` 없음"
        lines.append(item)
    notes = [n for n in check.get("notes", []) or [] if n]
    if notes:
        lines += ["", "notes"] + [f"- {n}" for n in notes]
    return text, "\n".join(lines)


def patch_title(entry: CveEntry, source_meta: dict | None) -> str:
    """diff 탭 제목: '원래 패치 (<committed_at 연-월>, 영향 버전 <advisory.affected_versions>)'."""
    committed = str((source_meta or {}).get("committed_at", "") or "")[:7] or "–"
    versions = ", ".join(entry.affected_versions) or "–"
    return f"원래 패치 ({committed}, 영향 버전 {versions})"


# --------------------------------------------------------------------------- 후보 평가 (evaluation.json, Step 4)
# scripts/evaluate_candidates.py 가 만든 examples/output/evaluation/evaluation.json. 화면은 파일 값만 쓰고
# 새 숫자를 계산하지 않는다 (비율은 % 표기만 바꿈). 없으면 예전 eval.json(load_eval), 그것도 없으면 '평가 전'.

EVALUATION_FILE = Path("evaluation") / "evaluation.json"
TRACK_ROWS = (("all", "전체"), ("track_A_B", "Track A+B (주 지표)"))


def load_evaluation(root: Path | None = None, local_output: bool | None = None) -> dict | None:
    """<산출물 폴더>/evaluation/evaluation.json (_artifact_dirs 순서). 없으면 None."""
    base = _root(root)
    for d in _artifact_dirs(local_output):
        value = _read_json(base / d / EVALUATION_FILE)
        if isinstance(value, dict):
            return value
    return None


def pct(x: Any) -> str:
    """파일의 비율(0~1)을 % 로만 바꿔 표시. 없으면 '–'."""
    return "–" if not isinstance(x, (int, float)) or isinstance(x, bool) else f"{x * 100:.1f}%"


def accuracy_rows(ev: dict) -> list[dict]:
    """후보 정확성 표: 전체 · Track A+B(주 지표) · 트랙별. 값은 accuracy 아래 그대로."""
    acc = ev.get("accuracy") or {}
    items = [(label, acc.get(key)) for key, label in TRACK_ROWS]
    items += [(f"Track {k}", v) for k, v in (acc.get("tracks") or {}).items()]
    return [{"구분": label, "후보": v.get("candidates"), "tp": v.get("tp"), "fp": v.get("fp"), "hold": v.get("hold"),
             "미검토": v.get("unreviewed"), "Precision": pct(v.get("precision")), "오탐률": pct(v.get("fp_rate"))}
            for label, v in items if isinstance(v, dict)]


def scan_rows(ev: dict) -> list[dict]:
    """유사 결함 탐지 표: CVE 별 템플릿 · 파싱 · 범위 · 후보 (scan 목록 그대로)."""
    return [{"CVE": s.get("cve"), "템플릿": s.get("template_id"), "파싱": s.get("files_parsed"),
             "범위": s.get("files_in_scope"), "후보": s.get("candidates")}
            for s in ev.get("scan", []) or [] if isinstance(s, dict)]


def fp_reason_rows(ev: dict) -> list[dict]:
    """fp 사유 분포: 사유 · 전체 · 트랙별 (fp_reasons 의 all 과 트랙 키). 파일에 없는 칸은 None('–')."""
    reasons = ev.get("fp_reasons") or {}
    total = reasons.get("all") or {}
    tracks = [k for k in reasons if k != "all"]
    desc = ev.get("fp_reason_desc") or {}
    return [{"사유": code, "전체": n, **{f"Track {t}": (reasons.get(t) or {}).get(code) for t in tracks},
             "설명": desc.get(code, "")} for code, n in total.items()]


def label_counts(candidates: list[dict] | None, labels_doc: dict | None) -> dict[str, int] | None:
    """후보 라벨 수 (labels.json label, 없으면 candidates.json label). 후보 파일이 없으면 None."""
    if candidates is None:
        return None
    out: dict[str, int] = {}
    for c in candidates:
        lab = candidate_label(c, labels_doc) or "unreviewed"
        out[lab] = out.get(lab, 0) + 1
    return out


# --------------------------------------------------------------------------- 팀원 PR 평가 결과 (#81 · #65 · #71)
# 저장소 루트 evaluation/<retro|reach|baseline>/result.json (집계만 커밋, 후보별 rows.json 은 L5 로 커밋 안 함).
# 파일이 없으면 None → 화면은 '… 결과 없음 (#NN 병합 후 연결)'. 값은 파일 그대로 (비율은 % 표기만).

EVAL_RESULTS_DIR = Path("evaluation")
RETRO_NONE = "회고 검증 결과 없음 (#81 병합 후 연결)"
BASELINE_NONE = "grep 비교 결과 없음 (#71 병합 후 연결)"
RESULT_SOURCES = {   # 이름 → (출처 파일, PR)
    "retro": ("evaluation/retro/result.json", "#81"),
    "reach": ("evaluation/reach/result.json", "#65"),
    "baseline": ("evaluation/baseline/result.json", "#71"),
}


def _load_eval_result(name: str, root: Path | None) -> dict | None:
    value = _read_json(_root(root) / EVAL_RESULTS_DIR / name / "result.json")
    return value if isinstance(value, dict) else None


LABEL_AGREEMENT_FILE = EVAL_RESULTS_DIR / "candidate-labeling" / "README.md"   # #83 (문서 그대로 표시)
LABEL_AGREEMENT_NONE = "라벨 일치도 결과 없음 (#83 병합 후 연결)"
LABEL_AGREEMENT_HELP = ("- 후보 식별자·위치는 문서에 없음 (L5)\n"
                        "- Precision 범위(53건)가 evaluation.json(35건)과 다름")


LABEL_AGREEMENT_RESULT = EVAL_RESULTS_DIR / "candidate-labeling" / "result.json"   # #83 집계 (숫자는 여기서)


def load_label_agreement_result(root: Path | None = None) -> dict | None:
    """#83 독립 라벨 일치도 집계 (evaluation/candidate-labeling/result.json). 없으면 None."""
    value = _read_json(_root(root) / LABEL_AGREEMENT_RESULT)
    return value if isinstance(value, dict) else None


def label_agreement_kappa(result: dict | None):
    """3분류(tp·hold·fp) Cohen's κ (agreement.three_class.cohen_kappa). 없으면 None."""
    return (((result or {}).get("agreement") or {}).get("three_class") or {}).get("cohen_kappa")


def label_agreement_revision(result: dict | None) -> str:
    """snapshot.aosp_revision ('android17-qpr2-release@008444ab') 의 @ 뒤 해시. 없으면 ''."""
    rev = str(((result or {}).get("snapshot") or {}).get("aosp_revision", "") or "")
    return rev.rsplit("@", 1)[-1] if rev else ""


def label_agreement_rows(result: dict) -> list[dict]:
    """일치도 표: 항목 × 3분류(tp·hold·fp) / 2분류(tp·hold vs fp). 값은 파일 그대로."""
    ag = result.get("agreement") or {}
    cols = (("3분류 (tp·hold·fp)", ag.get("three_class") or {}), ("2분류 (tp·hold vs fp)", ag.get("binary_positive_vs_fp") or {}))
    rows = [{"항목": "독립 라벨 대상 수", **{name: _v(ag.get("scope")) for name, _ in cols}}]
    for label, get in (("일치 수", lambda c: (c.get("exact_agreement") or {}).get("count")),
                       ("Pₒ (관측 일치도)", lambda c: (c.get("exact_agreement") or {}).get("rate")),
                       ("Pₑ (우연 일치도)", lambda c: c.get("expected_agreement")),
                       ("Cohen's κ", lambda c: c.get("cohen_kappa"))):
        rows.append({"항목": label, **{name: _v(get(c)) for name, c in cols}})
    return rows


def label_count_rows(result: dict) -> list[dict]:
    """counts: 구분별 tp·hold·fp·total, 그리고 독립 라벨 대상의 라벨러 A·B 3분류 수. 값은 파일 그대로."""
    rows = [{"구분": k, **{x: v.get(x) for x in ("tp", "hold", "fp", "total")}}
            for k, v in (result.get("counts") or {}).items() if isinstance(v, dict)]
    three = (result.get("agreement") or {}).get("three_class") or {}
    for who in ("A", "B"):
        c = three.get(f"{who}_counts")
        if isinstance(c, dict):
            rows.append({"구분": f"라벨러 {who} (독립 라벨 대상)", **{x: c.get(x) for x in ("tp", "hold", "fp")},
                         "total": None})
    return rows


def load_label_agreement(root: Path | None = None) -> str | None:
    """#83 독립 라벨 일치도 문서 (evaluation/candidate-labeling/README.md) 원문. 숫자를 따로 뽑지 않는다."""
    return _read_text(_root(root) / LABEL_AGREEMENT_FILE)


def load_retro(root: Path | None = None) -> dict | None:
    """#81 회고 검증 집계 (evaluation/retro/result.json)."""
    return _load_eval_result("retro", root)


def load_reach_summary(root: Path | None = None) -> dict | None:
    """#65 도달성 집계 (evaluation/reach/result.json)."""
    return _load_eval_result("reach", root)


def load_baseline(root: Path | None = None) -> dict | None:
    """#71 grep 비교 집계 (evaluation/baseline/result.json)."""
    return _load_eval_result("baseline", root)


def revision_warning(revision: str, target: "ScanTarget | None", what: str) -> str | None:
    """결과 파일의 aosp_revision 이 스캔 기준(aosp_target.md 커밋)과 다르면 경고 문구."""
    if not revision or not target or not target.commit or _same_revision(revision, target.commit):
        return None
    return f"{what} aosp_revision({revision[:8]}) 이 스캔 기준({target.commit[:8]}) 과 다름"


def _counts_text(d: Any) -> str:
    return " · ".join(f"{k} {v}" for k, v in d.items()) if isinstance(d, dict) and d else "–"


def _v(x: Any) -> str:
    return "–" if x is None or x == "" else str(x)


def retro_summary_rows(retro: dict) -> list[dict]:
    s = retro.get("summary") or {}
    return [{"항목": k, "값": v} for k, v in (
        ("규칙 시점 revision", _v(str(s.get("old_revision", "") or "")[:12])),
        ("LLM 사용", _v(s.get("llm"))),
        ("이후 공지 CVE 수", _v(s.get("later_cases"))),
        ("이후 공지 상태별", _counts_text(s.get("later_status"))),
        ("후보 수", _v(s.get("candidates"))),
        ("규칙별 후보 수", _counts_text(s.get("candidates_by_rule"))),
        ("일치 (method)", _v(s.get("method_matches"))),
        ("일치 (file)", _v(s.get("file_matches"))),
    )]


def retro_match_rows(retro: dict, rule_cve: str | None = None) -> list[dict]:
    """matches 표: 규칙 CVE · 이후 CVE · 수준 · 상태. rule_cve 를 주면 그 규칙 CVE 행만."""
    rows = [m for m in (retro.get("summary") or {}).get("matches", []) or [] if isinstance(m, dict)]
    if rule_cve is not None:
        rows = [m for m in rows if m.get("rule_cve") == rule_cve]
    return [{"규칙 CVE": m.get("rule_cve"), "이후 CVE": m.get("later_cve"), "수준": m.get("level"),
             "상태": m.get("later_status")} for m in rows]


def reach_summary_rows(reach: dict) -> list[dict]:
    s = reach.get("summary") or {}
    return [{"항목": k, "값": v} for k, v in (
        ("분석 / 전체 후보", f"{_v(s.get('analyzed'))} / {_v(s.get('candidates'))}"),
        ("status 분포", _counts_text(s.get("status"))),
        ("fp 분석 · 제외", f"{_v(s.get('fp_analyzed'))} · {_v(s.get('fp_dropped'))}"),
        ("tp·hold 분석 · 제외", f"{_v(s.get('tp_hold_analyzed'))} · {_v(s.get('tp_hold_dropped'))}"),
        ("fp 제외 사유별", _counts_text(s.get("fp_dropped_by_reason"))),
        ("measured_at", _v(s.get("measured_at"))),
        ("aosp_revision", _v(str(s.get("aosp_revision", "") or "")[:12])),
    )]


def baseline_summary_rows(baseline: dict) -> list[dict]:
    s = baseline.get("summary") or {}
    red = s.get("review_reduction") or {}
    return [{"항목": k, "값": v} for k, v in (
        ("grep 결과", _v(s.get("grep_hits"))),
        ("스캔 후보", _v(s.get("scan_candidates"))),
        ("도달성 뒤", _v(s.get("after_reach"))),
        ("tp · hold · fp", f"{_v(s.get('tp'))} · {_v(s.get('hold'))} · {_v(s.get('fp'))}"),
        ("도달성 뒤 tp · tp+hold", f"{_v(s.get('tp_after_reach'))} · {_v(s.get('tp_hold_after_reach'))}"),
        ("검토량 감소 (스캔 / grep)", pct(red.get("scan_vs_grep"))),
        ("검토량 감소 (도달성 뒤 / grep)", pct(red.get("reach_vs_grep"))),
    )]


def baseline_metric_rows(baseline: dict) -> tuple[list[dict], str]:
    """metrics(grep·scan·reach) 표와 설명 문구(note, ⓘ 용). 비율은 % 표기만."""
    metrics = (baseline.get("summary") or {}).get("metrics") or {}
    rows, notes = [], []
    for name, m in metrics.items():
        if not isinstance(m, dict):
            continue
        for key, value in m.items():
            if key == "note":
                notes.append(f"- **{name}**: {value}")
            else:
                rows.append({"구분": name, "지표": key, "값": pct(value)})
    return rows, "\n".join(notes)


def baseline_rule_rows(baseline: dict) -> list[dict]:
    keys = ("grep_hits", "grep_files", "scan_candidates", "after_reach", "tp", "hold", "fp")
    return [{"CVE": r.get("cve"), "템플릿": r.get("template_id"), "key_names": ", ".join(r.get("key_names") or []),
             **{k: r.get(k) for k in keys}} for r in baseline.get("rules", []) or [] if isinstance(r, dict)]


def candidate_list(data: Any) -> list[dict] | None:
    """CandidateSet / RankedCandidates(schemas.py) 의 ``candidates`` 목록. 파일이 없으면 None (= 스캔 전)."""
    if data is None:
        return None
    items = data.get("candidates", []) if isinstance(data, dict) else []
    return [c for c in items if isinstance(c, dict)]


CANDIDATE_FILES = ("ranked_candidates.json", "candidates.json")   # M7 순위 결과 우선, 없으면 M6 스캔 결과
RANKED_FILE = CANDIDATE_FILES[0]


class LoadedCandidate(dict):
    """load_candidates 가 돌려주는 후보: 내용은 파일 그대로(dict 와 같다고 비교됨), 읽은 파일 이름만 속성 source 로.

    점수 '–' 판단(is_ranked)에 쓴다: Streamlit 후보 화면·웹 판(aosp1day/web/api.py) 모두 이 값 하나로 정한다.
    키로 넣지 않으므로 화면·API 응답·후보 내용 비교에는 나가지 않는다.
    """

    source: str = ""


def is_ranked(c: Any) -> bool:
    """후보가 M7 순위 결과(RANKED_FILE)에서 읽혔는지. 점수 '–'(SCORE_NONE) 를 정하는 유일한 판단.

    load_candidates 가 붙인 source 로만 본다. source 를 모르면(그냥 dict, 빈 값) False = 점수 '–'.
    """
    return getattr(c, "source", "") == RANKED_FILE


def load_candidates(
    cve_id: str, root: Path | None = None, local_output: bool | None = None
) -> list[dict] | None:
    """ranked_candidates.json(M7) 우선, 없으면 candidates.json(M6). 둘 다 없으면 None."""
    for name in CANDIDATE_FILES:
        data = load_optional(cve_id, name, root, local_output)
        if data is not None:
            items = [LoadedCandidate(c) for c in candidate_list(data)]
            for c in items:
                c.source = name
            return items
    return None


def candidates_source(cve_id: str, root: Path | None = None, local_output: bool | None = None) -> str | None:
    """load_candidates 가 읽은 파일 이름 (ranked_candidates.json / candidates.json). 없으면 None."""
    for name in CANDIDATE_FILES:
        if find_optional(cve_id, name, root, local_output) is not None:
            return name
    return None


# 점수: candidates.json(M6) 의 score 0.0 은 "순위 안 매김" 기본값(schemas.Candidate.score)이라 점수로 보이지 않는다.
# ranked_candidates.json(M7) 이 있으면 그 파일의 score 를 그대로 쓴다 (연결 지점: candidate_row(ranked=True)).
SCORE_NONE = "–"
RANKING_NOTE = "M7 순위 결과 미반영 (#93)"
RANKING_SCOPE = ("순위 결과(ranked_candidates.json)가 남아 있지 않고 후보별 도달성 원본은 L5 로 커밋하지 않아, "
                 "점수·순위·LLM 검토는 이번 범위에서 제외. 수치는 README·발표 자료 기준.")   # 모듈 README '남은 일' 과 같은 뜻


# 변종 후보 표 열: design.md §12 candidate_table 열(서비스·메서드·Sink·누락 Guard·점수·검토·라벨)
# + #54 본문 4번 회고(Candidate.retro). 제안서 V3 의 신뢰도 = 점수, 회고 검증 상태 = 회고.
# 출처 필드 (design.md §2 Candidate = schemas.Candidate. 여기서는 읽기만):
#   서비스   : location.file 에서 모듈·패키지 (service_name)
#   메서드   : location.method (CodeRef, side="aosp")
#   Sink     : matched["sink"] (CodeRef) → "file:start_line"
#   누락 Guard: missing_guard
#   점수     : score (ranked_candidates.json 일 때만. candidates.json 이면 SCORE_NONE)
#   검토     : review.verdict (CandidateReview, M7) — 점수·순위·LLM 검토는 이번 범위에서 제외 (#93, RANKING_SCOPE) → 빈 칸
#   라벨     : label
#   회고     : retro (RetroMatch, M11) → "later_cve · level"
# Sink·회고의 문자열 모양은 대시보드 표시용 (Sink 는 candidates.json 의 matched.sink CodeRef 로 확인함).
# 회고(retro)는 지금 후보 파일에 없어 빈 칸 — 회고 집계는 보고서 > 회고 검증 (evaluation/retro, #81).
# 남은 일 (D-7, design.md §12 render_badges): 상태(status: superseded 등)와 배지 5종(inferred · flag_gated ·
#   superseded · synthesized · exploratory). 지금 후보 파일에 status·flag_gated 값이 없어 표시하지 않음.
# 도달성(reachability)은 표 열이 아니라 후보 상세(candidate_detail). 지금 파일에는 없음 → REACH_DETAIL_NONE.
# public 은 열로 보이지 않지만 load_candidates 가 원래 dict 를 그대로 들고 있다 (#54 본문 6번).
# 라벨: examples/output/labels.json 의 label(없으면 candidates.json label), fp 사유: labels.json fp_reason.
# #54 결정 3(라벨러별 labels.<라벨러>.json)은 실제로 labels.json 하나(항목마다 labeler) + #83 독립 라벨
#   (evaluation/candidate-labeling, 집계만)로 바뀜. 라벨 판정 기준표는 '라벨' 열 머리 ⓘ (label_criteria).
# 남은 일: 라벨 저장 (design.md §12 save_label) — 대시보드는 읽기만.
CANDIDATE_COLUMNS = ("서비스", "메서드", "Sink", "누락 Guard", "점수", "검토", "라벨", "fp 사유", "회고")

# 비공개 후보 (docs/limitations.md L5, PR #79 scripts/mask_l5.py 와 같은 기준):
# fp 로 확인된 후보만 위치·코드를 보이고, tp·hold·라벨 없음 후보는 위치·코드·note 를 "비공개 (L5)" 로 가린다.
# #79 병합 전(원본 위치 그대로)과 병합 후(id = <CVE>:masked-N, 값 = "(비공개: L5)", masked: true) 둘 다 처리한다.
L5_MASK = "(비공개: L5)"          # PR #79 mask_l5.py 가 파일에 쓰는 값
PRIVATE_TEXT = "비공개 (L5)"       # 화면 표시
PRIVATE_DETAIL_TEXT = "위치·코드·근거 비공개 (L5)"   # 비공개 후보 상세: 이 한 줄만
MASK_NOTICE = "공개 기준 마스킹 적용 중 (L5)"
MASK_HELP = "tp·hold·미라벨 후보의 위치·코드·근거는 표시하지 않음 (docs/limitations.md L5)"
REACH_NONE = "도달성 결과 없음 (#65 병합 후 연결)"   # 보고서 > 도달성 탭: evaluation/reach/result.json 이 없을 때
# 후보 상세: #65 는 집계만 커밋하고 후보별 결과(rows.json)는 L5 로 커밋하지 않음
REACH_DETAIL_NONE = "후보별 결과는 저장소에 없음 (L5) · 집계는 보고서 > 도달성"
LABELS_FILE = "labels.json"

# 서비스 칸: location.file 에서 (#59 나연 님 리뷰, 실제 candidates.json 의 file 값 기준)
#   services/core/java/com/android/server/<패키지>/… → 패키지 (예: wm, media, am)
#   services/<모듈>/…  (core 밖)                      → 모듈 (예: autofill)
#   그 밖 (core/java/… 등, server 바로 아래 파일)     → 파일 경로 그대로
_SERVICE_CORE = re.compile(r"^services/core/java/com/android/server/([^/]+)/")
_SERVICE_MODULE = re.compile(r"^services/(?!core/)([^/]+)/")


def service_name(file: str) -> str:
    if not file:
        return ""
    m = _SERVICE_CORE.match(file) or _SERVICE_MODULE.match(file)
    return m.group(1) if m else file


def load_labels(root: Path | None = None, local_output: bool | None = None) -> dict | None:
    """<산출물 폴더>/labels.json (_artifact_dirs 순서). 없으면 None."""
    base = _root(root)
    for d in _artifact_dirs(local_output):
        value = _read_json(base / d / LABELS_FILE)
        if isinstance(value, dict):
            return value
    return None


def label_entry(c: dict, labels_doc: dict | None) -> dict:
    """후보 id(= labels 키, #79 이후는 masked id) 로 찾은 labels 항목. 없으면 {}."""
    entry = ((labels_doc or {}).get("labels") or {}).get(c.get("id", ""))
    return entry if isinstance(entry, dict) else {}


def candidate_label(c: dict, labels_doc: dict | None) -> str:
    """labels.json label, 없으면 candidates.json label."""
    return str(label_entry(c, labels_doc).get("label") or c.get("label", "") or "")


def is_private(c: dict, labels_doc: dict | None) -> bool:
    """위치를 가려야 하는 후보: labels.json 에서 fp 가 아니거나(tp·hold·라벨 없음), 이미 마스킹된 후보."""
    if c.get("masked") or ":masked-" in str(c.get("id", "")):
        return True
    location = c.get("location") or {}
    if isinstance(location, dict) and location.get("file") == L5_MASK:
        return True
    return label_entry(c, labels_doc).get("label") != "fp"


def label_detail(c: dict, labels_doc: dict | None) -> dict | None:
    """후보 상세(Step 6)용 note·verified·labeler. 비공개 후보는 None (L5)."""
    if is_private(c, labels_doc):
        return None
    e = label_entry(c, labels_doc)
    return {k: e.get(k) for k in ("note", "verified", "labeler")} if e else None


def candidate_detail(c: dict, labels_doc: dict | None) -> list[tuple[str, str]] | None:
    """후보 상세(공개 후보만): (이름, 값) 목록. 비공개 후보는 None — 화면은 PRIVATE_DETAIL_TEXT 한 줄만.

    값은 파일에 있는 것만. 도달성은 후보에 reachability 가 있으면 그 값, 없으면 REACH_DETAIL_NONE.
    """
    if is_private(c, labels_doc):
        return None
    loc = c.get("location") or {}
    loc = loc if isinstance(loc, dict) else {}
    detail = label_detail(c, labels_doc) or {}
    where = f"{loc.get('file', '')}:{loc.get('start_line')}" if loc.get("file") and loc.get("start_line") else (loc.get("file") or "")
    revision = str(loc.get("revision", "") or "")
    basis = f"줄 번호: 스캔 대상 코드 기준 (side {loc.get('side', '–')}, revision {revision[:8] or '–'})"
    reach = c.get("reachability")
    rows = [
        ("위치", where), ("줄 기준", basis), ("snippet", str(loc.get("snippet", "") or "")),
        ("missing_guard", str(c.get("missing_guard", "") or "")), ("reason", str(c.get("reason", "") or "")),
        ("라벨 note", str(detail.get("note") or "")), ("verified", str(detail.get("verified") or "")),
        ("도달성", json.dumps(reach, ensure_ascii=False) if isinstance(reach, (dict, list)) else str(reach)
         if reach not in (None, "") else REACH_DETAIL_NONE),
    ]
    return rows


LIMITATIONS_FILE = Path("docs/limitations.md")
LABEL_CRITERIA_HEADING = "## 라벨 판정 기준표 (L4)"


def label_criteria(root: Path | None = None) -> str | None:
    """docs/limitations.md '라벨 판정 기준표 (L4)' 절의 표(tp·fp·hold 조건)를 문서 그대로. 없으면 None.

    변종 후보 표 '라벨' 열 머리 ⓘ (design.md §12 save_label 의 기준표 표시). 문구를 바꾸거나 요약하지 않는다.
    """
    text = _read_text(_root(root) / LIMITATIONS_FILE)
    if text is None or LABEL_CRITERIA_HEADING not in text:
        return None
    section = text.split(LABEL_CRITERIA_HEADING, 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("|")]
    return "\n".join(rows) or None


def fp_reason_help(labels_doc: dict | None) -> str:
    """fp 사유 열 ⓘ: labels.json fp_reasons 의 코드 → 설명."""
    reasons = (labels_doc or {}).get("fp_reasons") or {}
    return "\n".join(f"- **{k}**: {v}" for k, v in reasons.items())


def labels_note(labels_doc: dict | None) -> str:
    """변종 후보 ⓘ: disclosure(L5) 문구 + 라벨러 한 줄 (labels.json 값 그대로)."""
    if not labels_doc:
        return f"labels.json 없음 · tp·hold·라벨 없음 후보의 위치는 {PRIVATE_TEXT}"
    lines = []
    if labels_doc.get("disclosure"):
        lines.append(f"- 공개 기준: {labels_doc['disclosure']}")
    labelers = labels_doc.get("labelers") or {}
    if labelers:
        lines.append("- 라벨러 " + " · ".join(f"{k}: {v}" for k, v in labelers.items()))
    return "\n".join(lines)


def _code_ref_text(ref: Any) -> str:
    if not isinstance(ref, dict):
        return ""
    file, line = ref.get("file", ""), ref.get("start_line")
    return f"{file}:{line}" if file and line else file


def candidate_row(c: dict, labels_doc: dict | None = None, ranked: bool | None = None) -> dict[str, Any]:
    """후보 하나 → 표 한 줄 (CANDIDATE_COLUMNS). 값이 없으면 빈 문자열.

    비공개 후보(is_private)는 서비스·메서드·Sink 를 PRIVATE_TEXT 로 (라벨·fp 사유·누락 Guard 는 보임).
    ranked=False (M7 순위 결과 없이 candidates.json 만 읽음) 이면 점수는 SCORE_NONE.
    ranked=None(기본)이면 is_ranked(c) 로 정한다 (source 를 모르는 그냥 dict 면 SCORE_NONE).
    """
    if ranked is None:
        ranked = is_ranked(c)
    location = c.get("location") or {}
    review = c.get("review") or {}
    retro = c.get("retro") or {}
    private = is_private(c, labels_doc)
    return {
        "서비스": PRIVATE_TEXT if private else service_name(location.get("file", "") if isinstance(location, dict) else ""),
        "메서드": PRIVATE_TEXT if private else (location.get("method", "") if isinstance(location, dict) else ""),
        "Sink": PRIVATE_TEXT if private else _code_ref_text((c.get("matched") or {}).get("sink")),
        "누락 Guard": c.get("missing_guard", ""),
        "점수": c.get("score", "") if ranked else SCORE_NONE,
        "검토": review.get("verdict", "") if isinstance(review, dict) else "",
        "라벨": candidate_label(c, labels_doc),
        "fp 사유": str(label_entry(c, labels_doc).get("fp_reason") or ""),
        "회고": " · ".join(str(x) for x in (retro.get("later_cve"), retro.get("level")) if x)
        if isinstance(retro, dict) else "",
    }


# --------------------------------------------------------------------------- 화면용 경로 정리


_ABS_PATH = re.compile(r"(/(?![/*])|[A-Za-z]:[\\/])[^\n]*")   # /… 또는 C:\… 한 줄 전체 (// · /* 주석 같은 코드는 제외)


def _is_abs_path(text: str) -> bool:
    return bool(_ABS_PATH.fullmatch(text))


_WIN_DRIVE = re.compile(r"[A-Za-z]:[\\/]")


def display_path(text: str, root: PurePath | None = None) -> str:
    """절대 경로면 저장소 기준 상대 경로로. 저장소 밖이면 '<저장소 밖>/파일명'. 원본 파일은 바꾸지 않는다.

    Windows·Unix 모두 먼저 '경로.relative_to(저장소 루트)' 를 시도하고, ValueError 일 때만 저장소 밖으로 본다 (#59 리뷰).
    - 지금 OS 형식의 경로(Linux 의 /…, Windows 의 C:\…): Path.resolve() 로 정규화한 뒤 비교
    - 다른 OS 형식의 경로(Linux 에서 본 C:\…, Windows 에서 본 /…): resolve 하면 현재 폴더 아래로 잘못 붙으므로
      그 형식의 PurePath 로 글자 그대로 비교 (Windows 형식은 대소문자 구분 없음). '..' 가 있으면 정규화할 수 없어 저장소 밖
    """
    if not isinstance(text, str) or not _is_abs_path(text):
        return text
    flavor = PureWindowsPath if _WIN_DRIVE.match(text) else PurePosixPath
    name = flavor(text).name
    base = root if root is not None else REPO_ROOT
    try:
        if isinstance(Path(), flavor):   # 지금 OS 형식
            return Path(text).resolve().relative_to(Path(base).resolve()).as_posix()
        if ".." in flavor(text).parts:
            raise ValueError
        return flavor(text).relative_to(flavor(str(base))).as_posix()
    except ValueError:
        return f"<저장소 밖>/{name}"


def mask_abs_paths(value: Any, root: PurePath | None = None) -> Any:
    """JSON 값 안의 절대 경로 문자열을 화면용으로 바꾼 사본 (dict·list 재귀)."""
    if isinstance(value, dict):
        return {k: mask_abs_paths(v, root) for k, v in value.items()}
    if isinstance(value, list):
        return [mask_abs_paths(v, root) for v in value]
    if isinstance(value, str):
        return display_path(value, root)
    return value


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
    """'공지' 칸 ⓘ 설명. 표시할 것이 없으면 None.

    - 인벤토리 bulletin 과 advisory.bulletin 이 다르면 두 값을 출처와 함께
    - advisory.retro_cutoff_at 이 있으면 그 값과 retro_cutoff_basis (회고 검증 시간 기준, #57 Q4. 공지일과 따로 기록)
    화면의 '공지' 칸 값은 인벤토리 bulletin 그대로 둔다.
    """
    inv = entry.bulletin
    adv = entry.advisory_bulletin
    lines: list[str] = []
    if inv and adv and not adv.startswith(inv):
        lines += [
            f"- 인벤토리 bulletin: **{inv}** — CVE 레코드(NVD) 기준",
            f"- advisory.bulletin: **{adv}** — ASB 공지 표 기준",
        ]
    cutoff = entry.advisory.get("retro_cutoff_at", "")
    if cutoff:
        basis = entry.advisory.get("retro_cutoff_basis", "")
        lines.append(f"- 회고 검증 기준: **{cutoff}**" + (f" — {basis}" if basis else ""))
    return "\n".join(lines) or None
