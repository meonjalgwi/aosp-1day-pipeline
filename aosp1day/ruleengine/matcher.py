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


def _simple_type(t: str) -> str:
    t = re.sub(r"<.*>", "", t or "").replace("[]", "").strip()
    return t.rsplit(".", 1)[-1]


# 타입만으로는 뜻이 없는 범용 컨테이너. 이 타입이 receiver 면 변수 이름도 같이 본다 (기존 동작).
_GENERIC_CONTAINERS = {
    "Object", "String", "CharSequence", "Collection", "Iterable", "List", "ArrayList", "LinkedList",
    "Set", "HashSet", "LinkedHashSet", "TreeSet", "ArraySet", "Map", "HashMap", "LinkedHashMap",
    "TreeMap", "ArrayMap", "SparseArray", "SparseIntArray", "SparseBooleanArray", "SparseLongArray",
    "Queue", "Deque", "ArrayDeque", "Optional", "AtomicReference", "CopyOnWriteArrayList",
    "ConcurrentHashMap", "WeakHashMap", "Iterator", "StringBuilder",
    # 거의 모든 시스템 코드가 들고 있는 만능 객체 (타입이 같아도 같은 기능이라는 근거가 없음)
    "Context", "ContextImpl", "ContentResolver", "Handler", "Looper", "Binder", "IBinder",
}

_FAMILY_SUFFIX = re.compile(r"(?:Internal|Impl|Service|Stub|Proxy|Wrapper|Native)$")


def _type_family(t: str) -> str:
    """Android 서비스 계층 이름을 하나로 묶는다: IFoo / FooInternal / FooService / FooImpl → Foo.

    같은 API 가 버전에 따라 AIDL 인터페이스에서 LocalServices 내부 인터페이스로 옮겨 가는 일이
    흔하다 (예: IBackupManager.agentConnectedForUser → Android 17 BackupManagerInternal).
    """

    t = _simple_type(t)
    if len(t) > 2 and t[0] == "I" and t[1].isupper():
        t = t[1:]
    prev = None
    while prev != t:
        prev, t = t, _FAMILY_SUFFIX.sub("", t) or t
    return t


def _actual_receiver_type(call: Call, method: Method | None) -> str:
    """호출 receiver 의 정적 타입. receiver 가 없으면(암묵적 this) 그 메서드의 클래스."""

    if call.receiver == "super" and method is not None:
        # super.x() 는 감싸는 클래스의 부모 타입에 대한 호출이다 (생명주기 메서드 규칙의 위치 조건).
        return _simple_type(method.superclass)
    if call.receiver_type:
        return _simple_type(call.receiver_type)
    if not call.receiver and method is not None and not call.name.startswith("new "):
        return _simple_type(method.cls.rsplit("$", 1)[-1].rsplit(".", 1)[-1])
    return ""


def _receiver_type_ok(call: Call, expected: str, method: Method | None = None) -> bool | None:
    """True: 같은 타입이거나 하위 타입. False: 다른 타입으로 확인됨. None: 타입을 모름.

    같은 이름 API 의 무관한 호출(``today.get(Calendar.YEAR)`` 과 ``pkgOps.get(uid)``)을
    구분하기 위한 것. 모르면 None 으로 돌려 호출한 쪽이 놓침 없이 판단하게 한다.
    """

    if not expected:
        return None
    actual = _actual_receiver_type(call, method)
    if not actual:
        return None
    want = _simple_type(expected)
    if actual == want or _type_family(actual) == _type_family(want):
        return True
    if _HIERARCHY is not None:
        sub, _ = _HIERARCHY.is_subtype(actual, want)
        if sub:
            return True
    return False


def _is_parcel_reader(method: Method | None) -> bool:
    if method is None:
        return False
    return method.name in ("createFromParcel", "readFromParcel") or any(
        _simple_type(t) == "Parcel" for t, _ in method.params)


def _call_matches_shape(call: Call, shape: ApiShape, method: Method | None = None) -> bool:
    if shape.context == "parcel_reader" and not _is_parcel_reader(method):
        return False
    return (
        call.name == _leaf(shape.name)
        and _same_overload(call, shape)
        and _receiver_type_ok(call, shape.receiver_type, method) is not False
    )


def _call_matches_target_shape(call: Call, target: MatchTarget) -> bool:
    """원본 수정 지점 판정용: receiver 이름까지 같아야 한다."""

    return (
        call.name == _leaf(target.api)
        and _receiver_matches(call.receiver, target.receiver)
        and _same_overload(call, target)
    )


_CALLER_ID = re.compile(r"\bgetCalling(?:Uid|Pid|Package|UserId|AttributionSource)\s*\(|\bgetCallingUserHandle\s*\(")
_ASSIGN = re.compile(r"(?:^|[;{}(\s])([A-Za-z_$][\w$]*)\s*=(?!=)\s*([^;]+);")


def _input_names(method: Method) -> set[str]:
    """메서드 입력에서 온 이름: 파라미터 + 그걸(또는 호출자 신원을) 대입받은 지역 변수 (2단계까지)."""

    names = {name for _, name in method.params if name}
    body = method.body_text()
    assigns = _ASSIGN.findall(body)
    for _ in range(2):
        for lhs, rhs in assigns:
            if lhs not in names and (_tokens(rhs) & names or _CALLER_ID.search(rhs)):
                names.add(lhs)
    return names


def arg_from_input(call: Call, method: Method) -> bool:
    """호출 인자 중 하나라도 메서드 입력(파라미터·호출자 신원)에서 왔는가."""

    if not call.args:
        return False
    names = _input_names(method)
    for arg in call.args:
        if _CALLER_ID.search(arg) or _tokens(arg) & names:
            return True
    return False


def _call_like_target(
    call: Call, target: MatchTarget, method: Method | None = None, *, name_fallback: bool = True
) -> bool:
    """다른 위치의 후보 판정용: 이름·오버로드가 같고, receiver 는 타입으로 비교한다.

    타입을 알면 타입으로만 비교한다 (변수 이름이 달라도 같은 객체면 잡고, 이름이 같아도 다른
    타입이면 거른다). 타입을 모르면 기존처럼 receiver 이름으로 비교한다.
    """

    if call.name != _leaf(target.api) or not _same_overload(call, target):
        return False
    if target.input_arg and method is not None and not arg_from_input(call, method):
        # 원본은 외부 입력이 위험 호출에 닿는 모양이었다. 입력과 무관한 같은 호출은 거른다.
        return False
    typed = _receiver_type_ok(call, target.receiver_type, method)
    if typed is False:
        return False
    if _simple_type(target.receiver_type) in _GENERIC_CONTAINERS:
        # 범용 컨테이너는 타입이 맞아도 무관한 호출이 너무 많다 → 기존처럼 이름도 비교
        return _receiver_matches(call.receiver, target.receiver) if name_fallback else True
    if typed is not None:
        return typed
    if target.receiver_type:
        return True   # 원본 타입은 아는데 이 호출의 타입을 모름 → 놓치지 않게 남긴다
    # 원본 타입도 모름 → 기존 동작 (api_guard 는 receiver 이름 비교, perm_guard 는 비교 안 함)
    return _receiver_matches(call.receiver, target.receiver) if name_fallback else True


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


def _wrapper_guards(calls: list[Call], index: int, guard_names: set[str],
                    file_calls: dict[str, set[str]] | None) -> bool:
    """sink 앞에서 부른 같은 파일 helper 가 안에서 검사를 부르는가 (한 단계, 예: enforceAccess() -> checkCallingPermission)."""

    if not file_calls:
        return False
    for earlier in calls[:index]:
        if earlier.receiver not in ("", "this"):
            continue
        inner = file_calls.get(earlier.name)
        if inner and inner & guard_names:
            return True
    return False


def _match_perm_guard(
    logical_file: str, method: Method, calls: list[Call], rule: RuleSpec,
    file_calls: dict[str, set[str]] | None = None,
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
        # 원본 지점이 아니면 원본과 같은 오버로드·같은 receiver 타입일 때만 sink 로 본다.
        # (이전에는 이름만 봐서 인자 수가 다른 오버로드·무관한 ``get`` 까지 잡았다)
        if target is None and not any(
            _call_like_target(call, candidate, method, name_fallback=False) for candidate in rule.targets
        ):
            continue
        guarded = any(
            # @EnforcePermission 어노테이션이 생성하는 검사 (예: injectInputEventToInputFilter_enforcePermission()).
            # 메서드 전체에 대한 검사라 인자 비교 없이 인정한다.
            earlier.name == f"{method.name}_enforcePermission"
            for earlier in calls[:index]
        ) or any(
            (
                earlier.name in guard_names
                or (
                    earlier.name in conditional_guard_names
                    and earlier.in_condition
                )
            )
            and _guard_matches_target(earlier, target)
            for earlier in calls[:index]
        ) or (
            # 원본 지점 밖에서는 검사를 감싼 helper 도 검사로 인정 (원본 지점은 차분 검증 기준 유지)
            target is None and _wrapper_guards(calls, index, guard_names, file_calls)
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
        target = _target_for_call(rule, logical_file, method, call)
        if target is None and not any(
            _call_like_target(call, candidate, method)
            for candidate in rule.targets
        ):
            continue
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
        if not any(_call_matches_shape(call, shape, method) for shape in rule.unsafe_apis):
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
    # 같은 파일의 메서드별 호출 이름 (검사 래퍼 인식용: 메서드 안에서 검사를 부르는 helper)
    file_calls = {method.name: {c.name for c in calls} for method, calls in methods}
    for method, calls in methods:
        if rule.template_id == "perm_guard":
            hits.extend(_match_perm_guard(logical_file, method, calls, rule, file_calls))
        elif rule.template_id == "api_guard":
            hits.extend(_match_api_guard(logical_file, method, calls, rule))
        elif rule.template_id == "api_usage":
            hits.extend(_match_api_usage(logical_file, method, calls, rule))
        else:  # build_rule에서 막지만 직접 생성된 잘못된 RuleSpec도 거부한다.
            raise ValueError(f"UNSUPPORTED_TEMPLATE: {rule.template_id}")
    return hits
