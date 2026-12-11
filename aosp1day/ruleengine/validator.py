"""``sources/<CVE>`` 전체 파일에 규칙을 적용하는 차분 오라클."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
from pathlib import Path

from ..analysis.javatypes import TypeHierarchy
from .matcher import match_java_file, type_hierarchy
from .spec import RuleHit, RuleRun, RuleSpec, ValidationResult, load_json
from .templates import build_rule, template_path


@dataclass(frozen=True)
class SourcePair:
    logical_file: str
    before: Path
    after: Path


@dataclass(frozen=True)
class SourceMetadata:
    cve: str
    repository: str
    commit: str
    parent_commit: str


def _verify_hash(path: Path, expected: str, logical_file: str, side: str) -> None:
    if not expected:
        return
    actual = hashlib.sha256(path.read_bytes()).hexdigest()
    if actual != expected:
        raise ValueError(
            f"SOURCE_HASH_MISMATCH: {logical_file} {side} expected={expected} actual={actual}"
        )


def load_source_pairs(
    sources_root: Path, expected_cve: str = ""
) -> tuple[list[SourcePair], list[str], SourceMetadata]:
    """source.json에 선언된 before/after 쌍을 읽고 Java 외 파일을 제외한다."""

    meta_path = sources_root / "source.json"
    if not meta_path.is_file():
        raise FileNotFoundError(f"SOURCE_MANIFEST_NOT_FOUND: {meta_path}")
    meta = load_json(meta_path)
    manifest_cve = str(meta.get("cve", ""))
    if expected_cve and manifest_cve and manifest_cve != expected_cve:
        raise ValueError(
            f"SOURCE_CVE_MISMATCH: requested={expected_cve} manifest={manifest_cve}"
        )
    pairs: list[SourcePair] = []
    skipped: list[str] = []
    for entry in meta.get("changed_files", []):
        logical = str(entry.get("path", ""))
        if not logical.endswith(".java"):
            skipped.append(logical)
            continue
        before = sources_root / str(entry.get("before", ""))
        after = sources_root / str(entry.get("after", ""))
        if not before.is_file() or not after.is_file():
            raise FileNotFoundError(
                f"SOURCE_PAIR_NOT_FOUND: {logical} before={before} after={after}"
            )
        _verify_hash(before, str(entry.get("before_sha256", "")), logical, "before")
        _verify_hash(after, str(entry.get("after_sha256", "")), logical, "after")
        pairs.append(SourcePair(logical, before, after))
    if not pairs:
        raise ValueError(f"NO_SUPPORTED_JAVA_SOURCES: {sources_root}")
    metadata = SourceMetadata(
        cve=manifest_cve,
        repository=str(meta.get("repository", "")),
        commit=str(meta.get("commit", "")),
        parent_commit=str(meta.get("parent_commit", "")),
    )
    return pairs, skipped, metadata


def _run(pairs: list[SourcePair], side: str, rule: RuleSpec) -> RuleRun:
    hits: list[RuleHit] = []
    for pair in pairs:
        path = pair.before if side == "before" else pair.after
        hits.extend(match_java_file(path, pair.logical_file, rule))
    target_hits = [hit for hit in hits if hit.target_id]
    return RuleRun(
        target_hits=len(target_hits),
        other_hits=len(hits) - len(target_hits),
        matched_target_ids=sorted({hit.target_id for hit in target_hits}),
        hits=hits,
    )


def _status(rule: RuleSpec, before: RuleRun, after: RuleRun) -> tuple[str, str]:
    expected = {target.id for target in rule.targets}
    missing = sorted(expected - set(before.matched_target_ids))
    if missing:
        return "FAIL", "BEFORE_MISS:" + ",".join(missing)
    if after.target_hits:
        return "FAIL", "AFTER_HIT"
    if rule.max_other_hits is not None and after.other_hits > rule.max_other_hits:
        return "WARN", "OVERMATCH"
    return "PASS", ""


def _fill_super_receiver_types(rule: RuleSpec, pairs: list[SourcePair]) -> None:
    """``super.x()`` 타깃의 receiver 타입을 패치 전 소스의 부모 클래스로 채운다 (위치 조건).

    M2 패턴만으로는 부모 클래스를 모르므로, 원본 소스를 읽는 검증 단계에서 채운다.
    """

    from ..analysis.java_ast import parse_methods
    from .matcher import _call_matches_target_shape, _method_matches, _norm_path, arg_from_input

    # 값 출처 조건: 원본 타깃 호출의 인자가 메서드 입력에서 왔는지 (perm_guard·api_guard 만)
    if rule.template_id in ("perm_guard", "api_guard"):
        for target in rule.targets:
            for pair in pairs:
                if _norm_path(pair.logical_file) != _norm_path(target.file) or not Path(pair.before).is_file():
                    continue
                for method in parse_methods(Path(pair.before), pair.logical_file):
                    if not _method_matches(method, target.method):
                        continue
                    calls = list(method.calls()) + list(method.creations())
                    if any(_call_matches_target_shape(c, target) and arg_from_input(c, method) for c in calls):
                        target.input_arg = True

    for target in rule.targets:
        if target.receiver != "super" or target.receiver_type:
            continue
        for pair in pairs:
            if _norm_path(pair.logical_file) != _norm_path(target.file):
                continue
            path = getattr(pair, "before", None)
            if path is None or not Path(path).is_file():
                continue
            for method in parse_methods(Path(path), pair.logical_file):
                if _method_matches(method, target.method) and method.superclass:
                    target.receiver_type = method.superclass
                    break
            if target.receiver_type:
                break


def validate_rule(
    rule: RuleSpec,
    *,
    pattern_path: Path,
    sources_root: Path,
    rule_output_dir: Path,
    result_path: Path,
    decl_roots: list[Path] = (),
) -> ValidationResult:
    pairs, skipped, metadata = load_source_pairs(
        sources_root, expected_cve=rule.cve_id
    )
    _fill_super_receiver_types(rule, pairs)
    rule_path, query_path = rule.write(
        rule_output_dir, template_path(rule.template_id)
    )
    # 오버로드 구분용 상속 지도: 패치 전·후 소스 + 추가 선언 소스 (예: aosp/frameworks/base)
    hierarchy = TypeHierarchy([sources_root / "before", sources_root / "after", *decl_roots])
    with type_hierarchy(hierarchy):
        before = _run(pairs, "before", rule)
        after = _run(pairs, "after", rule)
    status, reason = _status(rule, before, after)
    pattern_output = result_path.parent / "pattern.json"
    enriched_pattern = load_json(pattern_path)
    enriched_pattern["rule"] = {
        "template_id": rule.template_id,
        "rule_body": query_path.read_text(encoding="utf-8"),
        "rule_file": str(rule_path),
        "before_target_match": before.target_hits > 0,
        "after_target_match": after.target_hits > 0,
        "after_other_match_count": after.other_hits,
        "validation_status": status,
        "validation_reason": reason,
    }
    pattern_output.parent.mkdir(parents=True, exist_ok=True)
    pattern_output.write_text(
        json.dumps(enriched_pattern, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    result = ValidationResult(
        schema_version="0.2",
        cve_id=rule.cve_id,
        rule_id=rule.rule_id,
        template_id=rule.template_id,
        repository=metadata.repository,
        commit=metadata.commit,
        parent_commit=metadata.parent_commit,
        status=status,
        reason=reason,
        before=before,
        after=after,
        expected_target_ids=[target.id for target in rule.targets],
        max_other_hits=rule.max_other_hits,
        pattern_file=str(pattern_path),
        pattern_output_file=str(pattern_output),
        sources_root=str(sources_root),
        rule_file=str(rule_path),
        query_file=str(query_path),
        skipped_files=skipped,
        analysis_scope=rule.analysis_scope,
        path_sensitive=rule.path_sensitive,
        caller_guard_checked=rule.caller_guard_checked,
    )
    result.write(result_path)
    return result


def validate_cve(
    cve_id: str,
    *,
    pattern_path: Path,
    sources_root: Path,
    output_root: Path,
    max_other_hits: int | None = None,
    decl_roots: list[Path] = (),
) -> ValidationResult:
    """CVE 하나의 패턴 → 규칙 생성 → 차분 검증을 한 번에 실행한다."""

    rule = build_rule(
        pattern_path, cve_id=cve_id, max_other_hits=max_other_hits
    )
    cve_output = output_root / cve_id
    return validate_rule(
        rule,
        pattern_path=pattern_path,
        sources_root=sources_root,
        rule_output_dir=cve_output / "rules",
        result_path=cve_output / ValidationResult.ARTIFACT,
        decl_roots=[Path(root) for root in decl_roots],
    )
