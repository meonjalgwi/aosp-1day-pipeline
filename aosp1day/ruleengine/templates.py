"""M2 패턴 JSON을 세 가지 결정적 규칙 템플릿으로 변환한다."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from ..analysis.guards import GuardDictionary
from ..analysis.javatypes import calls_in_snippet
from .spec import ApiShape, MatchTarget, RuleSpec, load_json


TEMPLATE_BY_PATTERN = {
    "GUARD_ADDITION": "perm_guard",
    "PRECONDITION_ADDITION": "api_guard",
    "API_REPLACEMENT": "api_usage",
}

TEMPLATE_DIR = Path(__file__).with_name("templates")
_IDENT = re.compile(r"\b[A-Za-z_$][\w$]*\b")
_CALL = re.compile(r"\b([A-Za-z_$][\w$]*)\s*\(")
_JAVA_WORDS = {
    "if", "else", "return", "throw", "new", "null", "true", "false",
    "this", "super", "class", "instanceof",
}


def _items(value: Any) -> list[dict[str, Any]]:
    if value is None:
        return []
    if isinstance(value, list):
        return [v for v in value if isinstance(v, dict)]
    return [value] if isinstance(value, dict) else []


def _method_name(signature: str) -> str:
    return signature.split("(", 1)[0]


def _receiver(snippet: str, api: str) -> str:
    matches = re.findall(rf"([A-Za-z_$][\w$\.]*)\s*\.\s*{re.escape(api)}\s*\(", snippet)
    return matches[-1] if matches else ""


def _call_arguments(snippet: str, api: str) -> str:
    marker = re.search(rf"\b{re.escape(api)}\s*\(", snippet)
    if not marker:
        return ""
    start = marker.end()
    depth = 1
    for pos in range(start, len(snippet)):
        char = snippet[pos]
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return snippet[start:pos]
    return snippet[start:]


def _argument_count(snippet: str, api: str, receiver: str = "") -> int | None:
    """패턴의 호출 조각에서 최상위 인자 수를 복원한다.

    M2가 구조화한 ``argc``/``args``가 없는 기존 패턴도 지원하기 위한 호환 경로다.
    직접 쉼표를 세면 제네릭(``Pair<A, B>``)·타입 인자 안 쉼표를 인자로 세므로 Tree-sitter 로 다시 읽는다.
    같은 이름 호출이 여럿이면 receiver 가 같은 호출을 고른다 (``Helper.create(x, y) + Holder.create(a, b, c)``).
    receiver 로 하나로 좁혀지지 않으면 추측하지 않고 None (인자 수 비교 안 함).
    """

    calls = [call for call in calls_in_snippet(snippet) if call.name == _leaf_name(api)]
    if receiver:
        leaf = receiver.rsplit(".", 1)[-1]
        same = [c for c in calls if c.receiver == receiver or c.receiver.rsplit(".", 1)[-1] == leaf]
        if same:
            calls = same
    if not calls:
        return None
    if len({len(c.args) for c in calls}) > 1:
        return None
    return len(calls[0].args)


def _leaf_name(api: str) -> str:
    return api.rsplit(".", 1)[-1]


def _shape_fields(item: dict[str, Any]) -> dict[str, Any]:
    """M2 호출 형태. 값이 없거나 형식이 다르면 비교에 쓰지 않는다."""

    arg_types = item.get("arg_types")
    overloads = item.get("overloads")
    params = item.get("params")
    receiver_type = str(item.get("receiver_type") or "")
    api = str(item.get("name") or item.get("call") or "")
    snippet = str(item.get("snippet") or "")
    receiver = str(item.get("receiver") or "") or (_receiver(snippet, _leaf_name(api)) if api else "")
    implicit = bool(api) and bool(snippet) and not receiver and re.search(
        rf"(?<![\w$.]){re.escape(_leaf_name(api))}\s*\(", snippet) is not None
    if not receiver_type and implicit and item.get("file"):
        # receiver 없는 호출(암묵적 this)은 그 파일의 클래스가 receiver 다.
        receiver_type = Path(str(item["file"])).stem
    if receiver in ("super", "this"):
        receiver_type = ""   # 부모·자기 클래스는 이름으로 비교할 수 없다 (위치 조건으로 다룸)
    return {
        "receiver_type": receiver_type,
        "arg_types": [str(t) for t in arg_types] if isinstance(arg_types, list) else [],
        "overloads": [list(map(str, o)) for o in overloads] if isinstance(overloads, list) and overloads else None,
        "params": [str(t) for t in params] if isinstance(params, list) else None,
    }


def _tokens(text: str) -> list[str]:
    # 문자열 리터럴의 단어는 데이터 흐름 토큰이 아니다.
    text = re.sub(r'"(?:\\.|[^"\\])*"', " ", text)
    return sorted({token for token in _IDENT.findall(text) if token not in _JAVA_WORDS})


def _predicate_apis(text: str) -> list[str]:
    return sorted({name for name in _CALL.findall(text) if name not in _JAVA_WORDS})


def _matching_locations(
    locations: list[dict[str, Any]], file: str, method: str
) -> list[dict[str, Any]]:
    method_name = _method_name(method)
    return [
        loc for loc in locations
        if loc.get("file") == file
        and _method_name(str(loc.get("method", ""))) == method_name
    ]


def _target(
    index: int,
    item: dict[str, Any],
    api_key: str,
    *,
    argc: int | None = None,
    guard_locations: list[dict[str, Any]] | None = None,
    preconditions: list[dict[str, Any]] | None = None,
) -> MatchTarget:
    api = str(item.get(api_key, ""))
    file = str(item.get("file", ""))
    method = str(item.get("method", ""))
    snippet = str(item.get("snippet", ""))
    guard_token_sets: list[list[str]] = []
    for loc in guard_locations or []:
        guard_api = str(loc.get("api", ""))
        tokens = _tokens(_call_arguments(str(loc.get("snippet", "")), guard_api))
        if tokens:
            guard_token_sets.append(tokens)

    predicate_apis: set[str] = set()
    predicate_tokens: set[str] = set()
    target_tokens = set(_tokens(snippet))
    for condition in preconditions or []:
        text = str(condition.get("text", ""))
        predicate_apis.update(_predicate_apis(text))
        predicate_tokens.update(set(_tokens(text)) & target_tokens)

    structured_args = item.get("args")
    if argc is None:
        if isinstance(item.get("argc"), int):
            argc = int(item["argc"])
        elif isinstance(structured_args, list):
            argc = len(structured_args)
        else:
            argc = _argument_count(snippet, api, str(item.get("receiver", "")) or _receiver(snippet, api))

    return MatchTarget(
        id=f"target-{index}",
        file=file,
        method=method,
        api=api,
        receiver=str(item.get("receiver", "")) or _receiver(snippet, api),
        argc=argc,
        **_shape_fields(item),
        guard_argument_token_sets=guard_token_sets,
        predicate_apis=sorted(predicate_apis),
        predicate_shared_tokens=sorted(predicate_tokens),
    )


# 같은 실수(타입을 지정하지 않은 역직렬화)의 형제 API: 이름 -> 타입 없는 버전의 인자 수.
# 패치가 그중 하나를 타입 지정 버전으로 바꿨으면 나머지도 같은 실수로 본다 (예: Lineage Profile 수정 커밋은
# readParcelableArray(null) 과 readParcelable(null) 을 함께 고침).
UNTYPED_FAMILIES = {
    # Parcelable 객체 읽기만. readValue·readMap 등 범용 컨테이너 읽기는 더 넓은 패턴이라 넣지 않음
    # (Android 17 에서 22건 추가, 대부분 Integer·Long 같은 기본 타입 읽기)
    "Parcel": {"readParcelable": 1, "readParcelableArray": 1, "readParcelableList": 2, "readParcelableCreator": 1},
    "Bundle": {"getParcelable": 1, "getParcelableArray": 1, "getParcelableArrayList": 1,
               "getSparseParcelableArray": 1, "getSerializable": 1},
    "Intent": {"getParcelableExtra": 1, "getParcelableArrayExtra": 1, "getParcelableArrayListExtra": 1,
               "getSerializableExtra": 1},
}
# Parcel 형제는 Parcel 을 푸는 메서드 안에서만 본다 (writeToParcel 반대편, 앱이 보낸 Parcel 을 system_server 가 풀 때)
FAMILY_CONTEXT = {"Parcel": "parcel_reader"}


def _untyped_family(unsafe_apis: list[ApiShape]) -> list[ApiShape]:
    have = {(a.receiver_type, a.name) for a in unsafe_apis}
    out: list[ApiShape] = []
    for recv, members in UNTYPED_FAMILIES.items():
        hit = any(rt == recv and n in members and next((a.argc for a in unsafe_apis if a.name == n), None)
                  in (members[n], None) for rt, n in have)
        if not hit:
            continue
        for name, argc in members.items():
            if (recv, name) not in have:
                out.append(ApiShape(name, argc, receiver_type=recv, context=FAMILY_CONTEXT.get(recv, "")))
    return out


def build_rule(
    pattern_path: Path,
    *,
    cve_id: str | None = None,
    max_other_hits: int | None = None,
) -> RuleSpec:
    """``patterns/<CVE>.json`` 을 matcher가 실행할 ``RuleSpec`` 으로 변환."""

    data = load_json(pattern_path)
    pattern_cve = str(data.get("patch", {}).get("cve", ""))
    if cve_id and pattern_cve and cve_id != pattern_cve:
        raise ValueError(
            f"PATTERN_CVE_MISMATCH: requested={cve_id} pattern={pattern_cve}"
        )
    cve = cve_id or pattern_cve
    if max_other_hits is not None and max_other_hits < 0:
        raise ValueError("RULE_INPUT_ERROR: max_other_hits must be >= 0")
    vuln = data.get("vuln_pattern") or {}
    pattern_type = str(vuln.get("pattern_type", ""))
    template_id = str(data.get("analysis", {}).get("suggested_template", "")) \
        or TEMPLATE_BY_PATTERN.get(pattern_type, "")
    if template_id not in {"perm_guard", "api_guard", "api_usage"}:
        raise ValueError(f"UNSUPPORTED_PATTERN: {pattern_type or '<empty>'}")

    targets: list[MatchTarget] = []
    guard_types: list[str] = []
    guard_apis: list[str] = []
    guard_condition_apis: list[str] = []
    predicate_apis: set[str] = set()
    unsafe_apis: list[ApiShape] = []
    safe_apis: list[ApiShape] = []

    if template_id == "perm_guard":
        guard = vuln.get("guard") or {}
        guard_types = [str(kind) for kind in guard.get("types", [])]
        direct = {str(api) for api in guard.get("apis", [])}
        conditional: set[str] = set()
        dictionary = GuardDictionary.load()
        for kind in guard_types:
            type_spec = dictionary.types.get(kind, {})
            direct.update(str(api) for api in type_spec.get("apis", []))
            conditional.update(
                str(api) for api in type_spec.get("condition_apis", [])
            )
        guard_apis = sorted(direct)
        guard_condition_apis = sorted(conditional)
        locations = _items(guard.get("locations"))
        for index, sink in enumerate(_items(vuln.get("sink")), 1):
            matching = _matching_locations(
                locations, str(sink.get("file", "")), str(sink.get("method", ""))
            )
            targets.append(
                _target(index, sink, "call", guard_locations=matching)
            )
        if not guard_apis or not targets:
            raise ValueError("RULE_INPUT_ERROR: perm_guard requires guard.apis and sink")

    elif template_id == "api_guard":
        preconditions = _items(vuln.get("precondition"))
        for index, target_api in enumerate(_items(vuln.get("target_api")), 1):
            matching = _matching_locations(
                preconditions,
                str(target_api.get("file", "")),
                str(target_api.get("method", "")),
            )
            target = _target(
                index, target_api, "call", preconditions=matching
            )
            targets.append(target)
            predicate_apis.update(target.predicate_apis)
        if not targets or not predicate_apis:
            raise ValueError(
                "RULE_INPUT_ERROR: api_guard requires precondition calls and target_api"
            )

    else:  # api_usage
        unsafe = _items(vuln.get("unsafe_api"))
        safe = _items(vuln.get("safe_api"))
        unsafe_apis = [
            ApiShape(str(api.get("name", "")), api.get("argc"), **_shape_fields(api))
            for api in unsafe
        ]
        safe_apis = [
            ApiShape(str(api.get("name", "")), api.get("argc"), **_shape_fields(api))
            for api in safe
        ]
        for index, api in enumerate(unsafe, 1):
            targets.append(
                _target(index, api, "name", argc=api.get("argc"))
            )
        unsafe_apis += _untyped_family(unsafe_apis)
        if not targets or not unsafe_apis:
            raise ValueError("RULE_INPUT_ERROR: api_usage requires unsafe_api")

    return RuleSpec(
        schema_version="0.2",
        rule_id=f"{cve}-{template_id}",
        cve_id=cve,
        template_id=template_id,
        pattern_type=pattern_type,
        targets=targets,
        guard_types=guard_types,
        guard_apis=guard_apis,
        guard_condition_apis=guard_condition_apis,
        predicate_apis=sorted(predicate_apis),
        unsafe_apis=unsafe_apis,
        safe_apis=safe_apis,
        max_other_hits=max_other_hits,
        template_file=f"{template_id}.scm",
    )


def template_path(template_id: str) -> Path:
    path = TEMPLATE_DIR / f"{template_id}.scm"
    if not path.is_file():
        raise FileNotFoundError(f"RULE_TEMPLATE_NOT_FOUND: {path}")
    return path
