"""M5 규칙과 차분 검증 산출물의 데이터 계약.

M2의 ``patterns/<CVE>.json`` 은 패치에서 관찰한 사실이고, 이 모듈의
``RuleSpec`` 은 그 사실을 실제 정적 matcher가 실행할 수 있게 정규화한 값이다.
검증 결과는 ``validation_result.json`` 으로 직렬화한다.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any


@dataclass
class MatchTarget:
    """원본 패치에서 반드시 전/후가 구분되어야 하는 호출 지점."""

    id: str
    file: str
    method: str
    api: str
    receiver: str = ""
    argc: int | None = None
    # 원본 호출 receiver 의 정적 타입 (M2 receiver_type). 다른 위치에서 같은 이름의 무관한 호출을 거른다.
    receiver_type: str = ""
    # 원본 호출의 인자가 메서드 입력(파라미터·호출자 신원)에서 왔는지. True 면 다른 위치도 그럴 때만 후보.
    input_arg: bool = False
    # M2 호출 형태 (patterns 의 arg_types·overloads·params). 없으면 argc 만 비교한다.
    arg_types: list[str] = field(default_factory=list)
    overloads: list[list[str]] | None = None
    params: list[str] | None = None
    guard_argument_token_sets: list[list[str]] = field(default_factory=list)
    predicate_apis: list[str] = field(default_factory=list)
    predicate_shared_tokens: list[str] = field(default_factory=list)


@dataclass
class ApiShape:
    """API 사용 형태. 같은 이름이라도 인자 수로 unsafe/safe를 구분한다."""

    name: str
    argc: int | None = None
    arg_types: list[str] = field(default_factory=list)
    overloads: list[list[str]] | None = None
    params: list[str] | None = None
    receiver_type: str = ""
    # 묶음 규칙으로 추가된 형제 API 의 위치 조건. "parcel_reader": Parcel 을 푸는 메서드 안에서만
    context: str = ""


@dataclass
class RuleSpec:
    schema_version: str
    rule_id: str
    cve_id: str
    template_id: str
    pattern_type: str
    targets: list[MatchTarget]
    guard_types: list[str] = field(default_factory=list)
    guard_apis: list[str] = field(default_factory=list)
    guard_condition_apis: list[str] = field(default_factory=list)
    predicate_apis: list[str] = field(default_factory=list)
    unsafe_apis: list[ApiShape] = field(default_factory=list)
    safe_apis: list[ApiShape] = field(default_factory=list)
    max_other_hits: int | None = None
    template_file: str = ""
    analysis_scope: str = "same_method_order"
    path_sensitive: bool = False
    caller_guard_checked: bool = False

    def write(self, output_dir: Path, template_source: Path) -> tuple[Path, Path]:
        """실행 파라미터와 사용한 Tree-sitter query를 함께 보관한다."""

        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / f"{self.rule_id}.json"
        query_path = output_dir / f"{self.rule_id}.scm"
        self.template_file = query_path.name
        query_path.write_text(template_source.read_text(encoding="utf-8"), encoding="utf-8")
        json_path.write_text(
            json.dumps(asdict(self), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return json_path, query_path


@dataclass
class RuleHit:
    file: str
    cls: str
    method: str
    line: int
    api: str
    receiver: str
    snippet: str
    reason: str
    target_id: str = ""


@dataclass
class RuleRun:
    target_hits: int = 0
    other_hits: int = 0
    matched_target_ids: list[str] = field(default_factory=list)
    hits: list[RuleHit] = field(default_factory=list)


@dataclass
class ValidationResult:
    schema_version: str
    cve_id: str
    rule_id: str
    template_id: str
    repository: str
    commit: str
    parent_commit: str
    status: str
    reason: str
    before: RuleRun
    after: RuleRun
    expected_target_ids: list[str]
    max_other_hits: int | None
    pattern_file: str
    pattern_output_file: str
    sources_root: str
    rule_file: str
    query_file: str
    skipped_files: list[str] = field(default_factory=list)
    generated_at: str = field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    analysis_scope: str = "same_method_order"
    path_sensitive: bool = False
    caller_guard_checked: bool = False

    ARTIFACT = "validation_result.json"

    def write(self, path: Path) -> Path:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(asdict(self), indent=2, ensure_ascii=False),
            encoding="utf-8",
        )
        return path


def load_json(path: Path) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))
