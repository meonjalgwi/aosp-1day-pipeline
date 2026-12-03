"""M5 정적 규칙 생성과 패치 전·후 차분 검증."""

from .matcher import match_java_file
from .spec import RuleSpec, ValidationResult
from .templates import build_rule
from .validator import SourceMetadata, load_source_pairs, validate_cve, validate_rule

__all__ = [
    "RuleSpec",
    "SourceMetadata",
    "ValidationResult",
    "build_rule",
    "load_source_pairs",
    "match_java_file",
    "validate_cve",
    "validate_rule",
]
