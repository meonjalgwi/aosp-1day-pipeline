"""호출 인자의 정적 타입을 파일 하나 안에서 가볍게 추정하고, 오버로드를 고른다.

전체 타입 검사기가 아니다. 같은 이름·같은 인자 수의 오버로드를 구분하는 데 필요한 만큼만 본다.

- 인자 타입: 리터럴, ``new T``, 캐스트, 메서드 파라미터, 지역 변수, 같은 파일의 필드,
  같은 클래스 메서드의 반환 타입. 모르면 ``""`` (와일드카드).
- 오버로드 선택: Java 의 "가장 구체적인 메서드" 규칙을 단순화했다. 인자마다 적합도
  (같은 타입 > 박싱 > 확대 변환 > 하위 타입 > Object) 를 더해 가장 높은 오버로드를 고르고, 동점이면 모호한 것으로 본다.
- 상속 관계: ``TypeHierarchy`` 가 소스 트리의 ``extends``·``implements`` 로 확인한다. 트리에 없는 타입
  (표준 라이브러리 일부 등) 은 "모름" 으로 두고 후보에서 빼지 않는다.
"""

from __future__ import annotations

import re
from pathlib import Path

from .java_ast import Call, Node, _iter_calls, _parser, _simple_type, _txt, normalize

_PRIMS = ("byte", "short", "char", "int", "long", "float", "double", "boolean")
_BOX = {"Byte": "byte", "Short": "short", "Character": "char", "Integer": "int", "Long": "long",
        "Float": "float", "Double": "double", "Boolean": "boolean"}
# 확대 변환 (JLS 5.1.2) 대상
_WIDEN = {
    "byte": {"short", "int", "long", "float", "double"},
    "short": {"int", "long", "float", "double"},
    "char": {"int", "long", "float", "double"},
    "int": {"long", "float", "double"},
    "long": {"float", "double"},
    "float": {"double"},
}
_NUM_RANK = ["int", "long", "float", "double"]
_SCOPE_STOP = ("method_declaration", "constructor_declaration", "lambda_expression", "class_body",
               "static_initializer")


# --- 인자 타입 추정 ------------------------------------------------------------

def _decl_type(src: bytes, type_node: Node | None, declarator: Node | None = None) -> str:
    t = _simple_type(_txt(src, type_node)) if type_node is not None else ""
    if declarator is not None:  # int a[] 처럼 이름 쪽에 붙은 배열 차원
        dims = declarator.child_by_field_name("dimensions")
        if dims is not None:
            t += _txt(src, dims).replace(" ", "")
    return t


def _contains(outer: Node, inner: Node) -> bool:
    return outer.start_byte <= inner.start_byte and inner.end_byte <= outer.end_byte


def _lookup_local(name: str, at: Node, src: bytes) -> str | None:
    """at 에서 보이는 지역 변수·파라미터의 타입. 가장 가까운 선언을 쓴다."""
    cur = at
    while cur.parent is not None:
        p = cur.parent
        # 같은 블록에서 at 보다 앞에 나온 선언
        for sib in p.named_children:
            if sib.start_byte >= cur.start_byte:
                break
            t = _declared_in(sib, name, src)
            if t is not None:
                return t
        # for (T x : ...) / for (T x = ...; ...) / catch (T e) / try (T r = ...) / 람다 파라미터
        if p.type == "enhanced_for_statement" and _txt(src, p.child_by_field_name("name")) == name:
            return _decl_type(src, p.child_by_field_name("type"))
        if p.type == "for_statement":
            for init in p.children_by_field_name("init"):
                t = _declared_in(init, name, src)
                if t is not None:
                    return t
        if p.type == "catch_clause":
            for c in p.named_children:
                if c.type == "catch_formal_parameter" and _txt(src, c.child_by_field_name("name")) == name:
                    ct = next((x for x in c.named_children if x.type == "catch_type"), None)
                    return "" if ct is None or "|" in _txt(src, ct) else _simple_type(_txt(src, ct))
        if p.type == "try_with_resources_statement":
            res = p.child_by_field_name("resources")
            for r in (res.named_children if res is not None else []):
                if r.type == "resource" and _txt(src, r.child_by_field_name("name")) == name:
                    return _var_type(r, r.child_by_field_name("value"), src)
        if p.type in ("method_declaration", "constructor_declaration", "lambda_expression"):
            plist = p.child_by_field_name("parameters")
            for prm in (plist.named_children if plist is not None else []):
                if prm.type == "formal_parameter" and _txt(src, prm.child_by_field_name("name")) == name:
                    return _decl_type(src, prm.child_by_field_name("type"), prm)
                if prm.type == "spread_parameter":
                    for c in prm.named_children:
                        if c.type == "variable_declarator" and _txt(src, c.child_by_field_name("name")) == name:
                            ty = next((x for x in prm.named_children if x.type != "variable_declarator"
                                       and "type" in x.type), None)
                            return _simple_type(_txt(src, ty)) + "[]" if ty is not None else ""
                if prm.type == "identifier" and _txt(src, prm) == name:  # 타입 없는 람다 파라미터
                    return ""
            if p.type != "lambda_expression":
                return None
        if p.type == "class_body":
            return None
        cur = p
    return None


def _var_type(holder: Node, value: Node | None, src: bytes) -> str:
    t = _decl_type(src, holder.child_by_field_name("type"))
    if t == "var":
        return expr_type(value, src) if value is not None else ""
    return t


def _declared_in(stmt: Node, name: str, src: bytes) -> str | None:
    if stmt.type != "local_variable_declaration":
        return None
    for d in stmt.children_by_field_name("declarator"):
        if _txt(src, d.child_by_field_name("name")) == name:
            t = _decl_type(src, stmt.child_by_field_name("type"), d)
            if t == "var":
                v = d.child_by_field_name("value")
                return expr_type(v, src) if v is not None else ""
            return t
    return None


def _enclosing_class_bodies(at: Node) -> list[Node]:
    out, cur = [], at.parent
    while cur is not None:
        if cur.type in ("class_body", "enum_body", "interface_body"):
            out.append(cur)
        cur = cur.parent
    return out


def _lookup_field(name: str, at: Node, src: bytes) -> str | None:
    for body in _enclosing_class_bodies(at):
        for m in body.named_children:
            if m.type in ("field_declaration", "constant_declaration"):
                for d in m.children_by_field_name("declarator"):
                    if _txt(src, d.child_by_field_name("name")) == name:
                        return _decl_type(src, m.child_by_field_name("type"), d)
    return None


def _enclosing_class_name(at: Node, src: bytes) -> str:
    cur = at.parent
    while cur is not None:
        if cur.type in ("class_declaration", "enum_declaration", "record_declaration", "interface_declaration"):
            return _txt(src, cur.child_by_field_name("name"))
        cur = cur.parent
    return ""


def _same_class_return(call: Node, src: bytes) -> str:
    """receiver 가 없거나 this 인 호출: 같은 클래스에 이름·인자 수가 맞는 메서드가 하나면 그 반환 타입."""
    obj = call.child_by_field_name("object")
    if obj is not None and obj.type != "this":
        return ""
    name = _txt(src, call.child_by_field_name("name"))
    args = call.child_by_field_name("arguments")
    argc = len(args.named_children) if args is not None else 0
    found = set()
    for body in _enclosing_class_bodies(call)[:1]:
        for m in body.named_children:
            if m.type == "method_declaration" and _txt(src, m.child_by_field_name("name")) == name:
                plist = m.child_by_field_name("parameters")
                params = [p for p in (plist.named_children if plist is not None else [])
                          if p.type in ("formal_parameter", "spread_parameter")]
                if len(params) == argc:
                    found.add(_simple_type(_txt(src, m.child_by_field_name("type"))))
    return found.pop() if len(found) == 1 else ""


def _numeric_join(a: str, b: str) -> str:
    a, b = _BOX.get(a, a), _BOX.get(b, b)
    if a in _PRIMS and b in _PRIMS and a != "boolean" and b != "boolean":
        ra = _NUM_RANK.index(a) if a in _NUM_RANK else 0
        rb = _NUM_RANK.index(b) if b in _NUM_RANK else 0
        return _NUM_RANK[max(ra, rb)]
    return ""


def expr_type(n: Node | None, src: bytes) -> str:
    """식의 정적 타입 (단순 이름). 모르면 ``""``. ``null`` 도 ``""`` (어느 참조 타입과도 맞음)."""
    if n is None:
        return ""
    t = n.type
    if t in ("string_literal", "text_block"):
        return "String"
    if t == "character_literal":
        return "char"
    if t in ("decimal_integer_literal", "hex_integer_literal", "octal_integer_literal", "binary_integer_literal"):
        return "long" if _txt(src, n)[-1:] in "lL" else "int"
    if t in ("decimal_floating_point_literal", "hex_floating_point_literal"):
        return "float" if _txt(src, n)[-1:] in "fF" else "double"
    if t in ("true", "false"):
        return "boolean"
    if t == "class_literal":
        return "Class"
    if t == "this":
        return _enclosing_class_name(n, src)
    if t == "object_creation_expression":
        return _simple_type(_txt(src, n.child_by_field_name("type")))
    if t == "array_creation_expression":
        base = _simple_type(_txt(src, n.child_by_field_name("type")))
        dims = sum(1 for c in n.named_children if c.type in ("dimensions_expr", "dimensions")
                   for _ in range(max(1, _txt(src, c).count("["))))
        return base + "[]" * max(1, dims)
    if t == "cast_expression":
        return _simple_type(_txt(src, n.child_by_field_name("type")))
    if t == "parenthesized_expression":
        return expr_type(n.named_children[0] if n.named_children else None, src)
    if t == "identifier":
        name = _txt(src, n)
        local = _lookup_local(name, n, src)
        if local is not None:
            return local
        fld = _lookup_field(name, n, src)
        return fld if fld is not None else ""
    if t == "field_access":
        obj = n.child_by_field_name("object")
        if obj is not None and obj.type == "this":
            fld = _lookup_field(_txt(src, n.child_by_field_name("field")), n, src)
            return fld or ""
        return ""
    if t == "array_access":
        arr = expr_type(n.child_by_field_name("array"), src)
        return arr[:-2] if arr.endswith("[]") else ""
    if t == "method_invocation":
        return _same_class_return(n, src)
    if t == "instanceof_expression":
        return "boolean"
    if t == "unary_expression":
        op = _txt(src, n.child_by_field_name("operator"))
        return "boolean" if op == "!" else expr_type(n.child_by_field_name("operand"), src)
    if t == "binary_expression":
        op = _txt(src, n.child_by_field_name("operator"))
        if op in ("==", "!=", "<", ">", "<=", ">=", "&&", "||"):
            return "boolean"
        lt = expr_type(n.child_by_field_name("left"), src)
        rt = expr_type(n.child_by_field_name("right"), src)
        if op == "+" and "String" in (lt, rt):
            return "String"
        return _numeric_join(lt, rt)
    if t == "ternary_expression":
        a = expr_type(n.child_by_field_name("consequence"), src)
        b = expr_type(n.child_by_field_name("alternative"), src)
        return a if a == b else ""
    return ""


def receiver_type(obj: Node | None, src: bytes) -> str:
    """receiver 식의 타입. 대문자로 시작하는 알 수 없는 이름은 정적 호출의 클래스 이름으로 본다."""
    if obj is None:
        return ""
    t = expr_type(obj, src)
    if t:
        return t
    if obj.type in ("identifier", "scoped_identifier", "field_access"):
        last = _txt(src, obj).split(".")[-1]
        if last[:1].isupper() and _lookup_local(last, obj, src) is None and _lookup_field(last, obj, src) is None:
            return last
    return ""


# --- 클래스 상속 관계 -----------------------------------------------------------

# frameworks/base 밖(Java 표준 라이브러리)이라 소스 트리에 없는 자주 쓰는 타입의 직접 상위 타입.
# 여기 적힌 타입은 상위 체인을 "끝까지 안다" 고 본다.
_JDK_SUPERS: dict[str, tuple[str, ...]] = {
    "Object": (),
    "String": ("Object", "CharSequence", "Comparable", "Serializable"),
    "CharSequence": ("Object",), "Comparable": ("Object",), "Serializable": ("Object",),
    "Cloneable": ("Object",), "Iterable": ("Object",), "AutoCloseable": ("Object",),
    "Closeable": ("AutoCloseable",), "Runnable": ("Object",), "Number": ("Object", "Serializable"),
    "Integer": ("Number", "Comparable"), "Long": ("Number", "Comparable"), "Short": ("Number", "Comparable"),
    "Byte": ("Number", "Comparable"), "Float": ("Number", "Comparable"), "Double": ("Number", "Comparable"),
    "Boolean": ("Object", "Serializable", "Comparable"), "Character": ("Object", "Serializable", "Comparable"),
    "Collection": ("Iterable",), "List": ("Collection",), "Set": ("Collection",), "Queue": ("Collection",),
    "Deque": ("Queue",), "SortedSet": ("Set",), "NavigableSet": ("SortedSet",),
    "Map": ("Object",), "SortedMap": ("Map",), "NavigableMap": ("SortedMap",),
    "ArrayList": ("List", "Cloneable", "Serializable"), "LinkedList": ("List", "Deque", "Cloneable", "Serializable"),
    "HashSet": ("Set", "Cloneable", "Serializable"), "LinkedHashSet": ("HashSet",),
    "TreeSet": ("NavigableSet", "Cloneable", "Serializable"),
    "HashMap": ("Map", "Cloneable", "Serializable"), "LinkedHashMap": ("HashMap",),
    "TreeMap": ("NavigableMap", "Cloneable", "Serializable"), "ArrayMap": ("Map",), "ArraySet": ("Set",),
    "Throwable": ("Object", "Serializable"), "Exception": ("Throwable",), "Error": ("Throwable",),
    "RuntimeException": ("Exception",), "SecurityException": ("RuntimeException",),
    "IllegalArgumentException": ("RuntimeException",), "IllegalStateException": ("RuntimeException",),
    "Enum": ("Object", "Comparable", "Serializable"), "Record": ("Object",),
    "Class": ("Object", "Serializable"), "File": ("Object", "Serializable", "Comparable"),
    "InputStream": ("Closeable",), "OutputStream": ("Closeable",),
}
_TYPE_DECL = re.compile(rb"\b(?:class|interface|enum|record)\s+([A-Za-z_$][\w$]*)")
_DECL_NODES = ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration",
               "annotation_type_declaration")


def _is_type_var(t: str) -> bool:
    """제네릭 타입 변수 (T, E, K, V, T1 ...) 는 어떤 참조 타입이든 받는다."""
    return bool(re.fullmatch(r"[A-Z][0-9]?", t))


class TypeHierarchy:
    """소스 트리에서 ``class X extends Y implements Z`` 를 모아 만든 상속 지도.

    파일을 처음부터 다 파싱하지 않는다: 타입 이름 → 선언 파일 위치만 텍스트로 훑어 두고,
    필요한 타입의 파일만 Tree-sitter 로 읽는다. 같은 단순 이름 타입이 여러 패키지에 있으면
    상위 타입을 합치고 "끝까지 모름" 으로 표시한다.
    """

    def __init__(self, roots: list[Path | str] = ()) -> None:
        self.roots = [Path(r) for r in roots if Path(r).is_dir()]
        self._where: dict[str, list[Path]] | None = None
        self._direct: dict[str, tuple[set[str], bool]] = {}
        self._parsed: dict[Path, dict[str, set[str]]] = {}

    def _index(self) -> dict[str, list[Path]]:
        if self._where is None:
            self._where = {}
            for root in self.roots:
                for f in sorted(root.rglob("*.java")):
                    try:
                        data = f.read_bytes()
                    except OSError:
                        continue
                    for name in set(_TYPE_DECL.findall(data)):
                        self._where.setdefault(name.decode("utf-8", "replace"), []).append(f)
        return self._where

    def _decls_in(self, f: Path) -> dict[str, set[str]]:
        if f not in self._parsed:
            src = f.read_bytes()
            out: dict[str, set[str]] = {}
            stack = [_parser().parse(src).root_node]
            while stack:
                n = stack.pop()
                if n.type in _DECL_NODES:
                    name = _txt(src, n.child_by_field_name("name"))
                    sup: set[str] = set()
                    for c in n.children:
                        if c.type in ("superclass", "super_interfaces", "extends_interfaces"):
                            for t in _type_names(c, src):
                                sup.add(t)
                    if n.type == "enum_declaration":
                        sup.add("Enum")
                    elif n.type == "record_declaration":
                        sup.add("Record")
                    elif not sup or n.type == "interface_declaration":
                        sup.add("Object")
                    out.setdefault(name, set()).update(sup)
                stack.extend(n.children)
            self._parsed[f] = out
        return self._parsed[f]

    def direct(self, name: str) -> tuple[set[str], bool]:
        """직접 상위 타입과, 선언을 하나로 확정했는지."""
        if name in self._direct:
            return self._direct[name]
        if name in _JDK_SUPERS:
            res = (set(_JDK_SUPERS[name]), True)
        else:
            sets = [d[name] for f in self._index().get(name, []) for d in [self._decls_in(f)] if name in d]
            if not sets:
                res = (set(), False)
            else:
                res = (set().union(*sets), all(x == sets[0] for x in sets))
        self._direct[name] = res
        return res

    def ancestors(self, name: str) -> tuple[dict[str, int], bool]:
        """모든 상위 타입과 거리, 그리고 체인을 끝까지 알았는지."""
        dist, complete, frontier = {}, True, [(name, 0)]
        seen = {name}
        while frontier:
            cur, d = frontier.pop(0)
            sup, known = self.direct(cur)
            complete &= known
            for s in sup:
                if s not in seen:
                    seen.add(s)
                    dist[s] = d + 1
                    frontier.append((s, d + 1))
        return dist, complete

    def is_subtype(self, sub: str, sup: str) -> tuple[bool | None, int]:
        """(True, 거리) / (False, 0) 확실히 아님 / (None, 0) 모름."""
        dist, complete = self.ancestors(sub)
        if sup in dist:
            return True, dist[sup]
        return (False, 0) if complete else (None, 0)


def _type_names(node: Node, src: bytes) -> list[str]:
    out, stack = [], [node]
    while stack:
        n = stack.pop()
        if n.type in ("type_identifier", "scoped_type_identifier", "generic_type"):
            out.append(_simple_type(_txt(src, n)))
            continue
        stack.extend(n.children)
    return out


# --- 오버로드 선택 --------------------------------------------------------------

def is_varargs(params: list[str]) -> bool:
    return bool(params) and params[-1].endswith("...")


def arity_ok(argc: int, params: list[str]) -> bool:
    """가변 인자(T...) 면 고정 인자 수 이상, 아니면 정확히 같아야 한다."""
    if is_varargs(params):
        return argc >= len(params) - 1
    return argc == len(params)


def _compat(arg: str, param: str, hier: TypeHierarchy | None = None) -> float | None:
    """인자 하나의 적합도. 클수록 구체적, None 은 확실히 안 맞음.

    4=같은 타입, 3=박싱·언박싱, 2=원시 타입 확대 변환, 1.5~1.9=하위 타입(가까울수록 큼),
    1=Object/Number 로 받음, 0=모름(어느 한쪽 타입을 모르거나 상속 관계를 확인 못 함).
    """
    if not arg or not param or _is_type_var(param) or _is_type_var(arg):
        return 0
    if arg == param:
        return 4
    a_prim, p_prim = _BOX.get(arg, arg), _BOX.get(param, param)
    if a_prim == p_prim:
        return 3
    if param == "Object" or (param == "Number" and a_prim in _NUM_RANK + ["byte", "short"]):
        return 1
    if a_prim in _PRIMS or p_prim in _PRIMS:     # 원시 타입이 끼면 확대 변환만 허용
        if a_prim in _PRIMS and p_prim in _PRIMS:
            return 2 if p_prim in _WIDEN.get(a_prim, set()) else None
        return None
    if arg.endswith("[]") != param.endswith("[]"):
        return None
    if arg.endswith("[]"):                       # 배열은 원소 타입으로 비교
        return _compat(arg[:-2], param[:-2], hier)
    if arg == "String" or param == "String":     # String 은 final
        return None
    if hier is not None:
        sub, d = hier.is_subtype(arg, param)
        if sub:
            return 1.5 + 0.4 / d
        if sub is False:
            return None
    return 0


def _fit(arg_types: list[str], params: list[str], hier: TypeHierarchy | None = None) -> float | None:
    """오버로드 하나에 대한 적합 점수. 안 맞으면 None."""
    if not arity_ok(len(arg_types), params):
        return None
    score = 0
    fixed = params[:-1] if is_varargs(params) else params
    for a, p in zip(arg_types, fixed):
        c = _compat(a, p, hier)
        if c is None:
            return None
        score += c
    if is_varargs(params):
        elem = params[-1][:-3]
        rest = arg_types[len(fixed):]
        if len(rest) == 1 and rest[0] == elem + "[]":   # 배열을 그대로 넘긴 경우
            return score + 4
        for a in rest:
            c = _compat(a, elem, hier)
            if c is None:
                return None
            score += c
    return score


def select_overload(arg_types: list[str], overloads: list[list[str]],
                    hier: TypeHierarchy | None = None) -> list[int]:
    """호출이 고를 수 있는 오버로드 번호들. 하나면 확정, 여러 개면 모호(타입을 몰라서 동점)."""
    scored = [(i, _fit(arg_types, p, hier)) for i, p in enumerate(overloads)]
    ok = [(i, s) for i, s in scored if s is not None]
    if not ok:
        return []
    # Java 는 가변 인자 없이 맞는 오버로드가 있으면 가변 인자 오버로드를 고르지 않는다 (JLS 15.12.2)
    fixed = [(i, s) for i, s in ok if not is_varargs(overloads[i])]
    if fixed:
        ok = fixed
    best = max(s for _, s in ok)
    return [i for i, s in ok if s == best]


def same_overload(arg_types: list[str], target_params: list[str],
                  overloads: list[list[str]] | None, hier: TypeHierarchy | None = None) -> bool:
    """이 호출이 target_params 오버로드를 부를 수 있는가.

    오버로드 목록을 모르면 인자 수(가변 인자 고려)만 본다. 목록을 알면 가장 잘 맞는 후보에
    target 이 들어 있어야 한다 (동점이면 놓치지 않도록 같은 것으로 본다).
    """
    if not overloads:
        return arity_ok(len(arg_types), target_params)
    if target_params not in overloads:
        overloads = overloads + [target_params]
    best = select_overload(arg_types, overloads, hier)
    return overloads.index(target_params) in best


def call_shape_matches(call_types: list[str], *, argc: int | None = None, arg_types: list[str] | None = None,
                       overloads: list[list[str]] | None = None, params: list[str] | None = None,
                       hier: TypeHierarchy | None = None) -> bool:
    """규칙의 호출 형태(M2 패턴 값)와 실제 호출이 같은 오버로드인가. C matcher 용.

    1. ``params`` (M2 가 고른 오버로드) 가 있으면: 이 호출도 같은 오버로드를 고르는가
    2. ``overloads`` 만 있으면(동점이라 하나로 못 고름): 둘이 고를 수 있는 오버로드가 겹치는가
    3. 선언을 모르면: 인자 수가 같고, 위치별 타입이 확실히 안 맞는 곳이 없는가
       (원시 vs 참조, String vs 다른 타입, 상속 지도로 서로 상위·하위가 아님이 확인된 타입)
    """
    if params:
        return same_overload(call_types, params, overloads, hier)
    if overloads and arg_types:
        mine = set(select_overload(arg_types, overloads, hier))
        if mine:
            return bool(mine & set(select_overload(call_types, overloads, hier)))
    if argc is not None and len(call_types) != argc:
        return False
    if arg_types and len(arg_types) == len(call_types):
        return all(_compat(c, t, hier) is not None or _compat(t, c, hier) is not None
                   for c, t in zip(call_types, arg_types))
    return True


# --- 코드 조각에서 호출 다시 읽기 -----------------------------------------------

def calls_in_snippet(snippet: str) -> list[Call]:
    """패턴의 ``snippet`` 같은 식 조각을 Tree-sitter 로 다시 읽는다 (제네릭·람다·문자열 안 쉼표 안전).

    구조화된 ``args`` 가 없는 예전 패턴의 인자 수 복원용이다.
    """
    body = snippet.strip().rstrip(";")
    src = f"class __S {{ void __m() {{ Object __x = {body}; }} }}".encode("utf-8")
    tree = _parser().parse(src)
    if tree.root_node.has_error:
        src = f"class __S {{ void __m() {{ {body}; }} }}".encode("utf-8")
        tree = _parser().parse(src)
    return list(_iter_calls(tree.root_node, src))


__all__ = ["expr_type", "receiver_type", "arity_ok", "is_varargs", "select_overload", "same_overload",
           "call_shape_matches", "TypeHierarchy",
           "calls_in_snippet", "normalize"]
