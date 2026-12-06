"""세 규칙 템플릿의 파일 단위 결정적 matcher.

Tree-sitter는 Java 메서드·호출·조건을 추출하고, Python matcher가 호출 순서와
규칙 파라미터를 판정한다. P0 범위는 같은 메서드 안의 순서이며 path-sensitive
분석과 상위 caller의 Guard는 아직 수행하지 않는다.
"""

from __future__ import annotations

import re
from pathlib import Path

from ..analysis.java_ast import Call, Method, parse_methods
from contextlib import contextmanager

from ..analysis.javatypes import TypeHierarchy, call_shape_matches
from .spec import ApiShape, MatchTarget, RuleHit, RuleSpec


_IDENT = re.compile(r"\b[A-Za-z_$][\w$]*\b")
_JAVA_WORDS = {
    "if", "else", "return", "throw", "new", "null", "true", "false",
    "this", "super", "class", "instanceof",
}


def _norm_path(value: str) -> str:
    return value.replace("\\", "/").lstrip("./")


def _leaf(value: str) -> str:
    return value.rsplit(".", 1)[-1]


def _tokens(text: str) -> set[str]:
    text = re.sub(r'"(?:\\.|[^"\\])*"', " ", text)
    return {token for token in _IDENT.findall(text) if token not in _JAVA_WORDS}


def _method_matches(method: Method, expected: str) -> bool:
    if not expected:
        return True
    if "(" in expected:
        return method.signature == expected
    return method.name == expected


def _receiver_matches(actual: str, expected: str) -> bool:
    if not expected:
        return True
    return actual == expected or actual.endswith("." + expected) or expected.endswith("." + actual)


# 오버로드 비교에 쓰는 상속 지도. validator 가 실행 동안만 설정한다 (type_hierarchy).
_HIERARCHY: TypeHierarchy | None = None


@contextmanager
def type_hierarchy(hierarchy: TypeHierarchy | None):
    global _HIERARCHY
    previous, _HIERARCHY = _HIERARCHY, hierarchy
    try:
        yield
    finally:
        _HIERARCHY = previous


def _same_overload(call: Call, shape: ApiShape | MatchTarget) -> bool:
    """같은 이름이라도 다른 오버로드면 제외한다 (인자 타입·가변 인자 고려, javatypes)."""

    return call_shape_matches(
        list(call.arg_types) or [""] * len(call.args),
        argc=shape.argc,
        arg_types=shape.arg_types,
        overloads=shape.overloads,
        params=shape.params,
        hier=_HIERARCHY,
    )


def _call_matches_shape(call: Call, shape: ApiShape) -> bool:
    return call.name == _leaf(shape.name) and _same_overload(call, shape)


def _call_matches_target_shape(call: Call, target: MatchTarget) -> bool:
    return (
        call.name == _leaf(target.api)
        and _receiver_matches(call.receiver, target.receiver)
        and _same_overload(call, target)
    )


def _target_for_call(
    rule: RuleSpec,
    logical_file: str,
    method: Method,
    call: Call,
) -> MatchTarget | None:
    rel = _norm_path(logical_file)
    for target in rule.targets:
        if _norm_path(target.file) != rel:
            continue
        if not _method_matches(method, target.method):
            continue
        if not _call_matches_target_shape(call, target):
            continue
        return target
    return None


def _guard_matches_target(call: Call, target: MatchTarget | None) -> bool:
    """원본 수정 지점에서는 같은 이름의 무관한 Guard를 구분한다.

    예: CVE-2024-0037 SaveUi에는 패치 전에도 다른 값에 대한
    ``sanitizeRemoteView``가 있으므로, 패치가 추가한 호출 인자의 식별자도 본다.
    다른 후보 위치에서는 과적합을 피하기 위해 API 이름만 사용한다.
    """

    if target is None or not target.guard_argument_token_sets:
        return True
    actual = set().union(*(_tokens(arg) for arg in call.args)) if call.args else set()
    return any(set(required).issubset(actual) for required in target.guard_argument_token_sets)


def _hit(
    logical_file: str,
    method: Method,
    call: Call,
    reason: str,
    target: MatchTarget | None,
) -> RuleHit:
    return RuleHit(
        file=_norm_path(logical_file),
        cls=method.cls,
        method=method.signature,
        line=call.line,
        api=call.name,
        receiver=call.receiver,
        snippet=call.text,
        reason=reason,
        target_id=target.id if target else "",
    )


def _match_perm_guard(
    logical_file: str, method: Method, calls: list[Call], rule: RuleSpec
) -> list[RuleHit]:
    guard_names = {_leaf(api) for api in rule.guard_apis}
    conditional_guard_names = {
        _leaf(api) for api in rule.guard_condition_apis
    }
    sink_names = {_leaf(target.api) for target in rule.targets}
    hits: list[RuleHit] = []
    for index, call in enumerate(calls):
        if call.name not in sink_names:
            continue
        target = _target_for_call(rule, logical_file, method, call)
        guarded = any(
            (
                earlier.name in guard_names
                or (
                    earlier.name in conditional_guard_names
                    and earlier.in_condition
                )
            )
            and _guard_matches_target(earlier, target)
            for earlier in calls[:index]
        )
        if not guarded:
            hits.append(
                _hit(
                    logical_file,
                    method,
                    call,
                    "missing_guard_before_sink",
                    target,
                )
            )
    return hits


def _condition_protects(
    text: str,
    target: MatchTarget | None,
    required_apis: set[str],
) -> bool:
    if not any(re.search(rf"\b{re.escape(api)}\s*\(", text) for api in required_apis):
        return False
    if target is None or not target.predicate_shared_tokens:
        return True
    present = _tokens(text)
    return set(target.predicate_shared_tokens).issubset(present)


def _match_api_guard(
    logical_file: str, method: Method, calls: list[Call], rule: RuleSpec
) -> list[RuleHit]:
    conditions = sorted(method.conditions(), key=lambda condition: condition.line)
    hits: list[RuleHit] = []
    for call in calls:
        # ``create``처럼 흔한 이름은 선언 타입/receiver까지 규칙의 일부로 본다.
        # 지역 변수명인 경우에도 seed 규칙의 대조군 과탐을 줄이는 데 유효하다.
        if not any(
            _call_matches_target_shape(call, candidate)
            for candidate in rule.targets
        ):
            continue
        target = _target_for_call(rule, logical_file, method, call)
        required = {
            _leaf(api)
            for api in (target.predicate_apis if target else rule.predicate_apis)
        }
        protected = any(
            condition.early_exit
            and condition.line < call.line
            and _condition_protects(condition.text, target, required)
            for condition in conditions
        )
        if not protected:
            hits.append(
                _hit(
                    logical_file,
                    method,
                    call,
                    "missing_precondition_before_api",
                    target,
                )
            )
    return hits


def _match_api_usage(
    logical_file: str, method: Method, calls: list[Call], rule: RuleSpec
) -> list[RuleHit]:
    hits: list[RuleHit] = []
    for call in calls:
        if not any(_call_matches_shape(call, shape) for shape in rule.unsafe_apis):
            continue
        target = _target_for_call(rule, logical_file, method, call)
        hits.append(
            _hit(logical_file, method, call, "unsafe_api_usage", target)
        )
    return hits


def match_java_file(path: Path, logical_file: str, rule: RuleSpec) -> list[RuleHit]:
    """Java 파일 하나에 규칙을 적용한다."""

    return match_methods(logical_file, parsed_methods(path, logical_file), rule)


def parsed_methods(path: Path, logical_file: str) -> list[tuple[Method, list[Call]]]:
    """파일을 한 번 파싱해 (메서드, 줄 순 호출 목록)을 만든다. 규칙 여러 개에 재사용 (M6 스캔)."""

    out = []
    for method in parse_methods(path, _norm_path(logical_file)):
        calls = list(method.calls()) + list(method.creations())
        # Python sort는 stable하므로 같은 줄에서는 AST 순서를 유지한다.
        calls.sort(key=lambda call: call.line)
        out.append((method, calls))
    return out


def match_methods(
    logical_file: str, methods: list[tuple[Method, list[Call]]], rule: RuleSpec
) -> list[RuleHit]:
    """파싱해 둔 메서드들에 규칙 하나를 적용한다."""

    hits: list[RuleHit] = []
    for method, calls in methods:
        if rule.template_id == "perm_guard":
            hits.extend(_match_perm_guard(logical_file, method, calls, rule))
        elif rule.template_id == "api_guard":
            hits.extend(_match_api_guard(logical_file, method, calls, rule))
        elif rule.template_id == "api_usage":
            hits.extend(_match_api_usage(logical_file, method, calls, rule))
        else:  # build_rule에서 막지만 직접 생성된 잘못된 RuleSpec도 거부한다.
            raise ValueError(f"UNSUPPORTED_TEMPLATE: {rule.template_id}")
    return hits
