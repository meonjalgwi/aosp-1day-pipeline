"""M3 도달성 분석: 후보 메서드에서 호출자를 거꾸로 따라가 Binder 진입점과 경로 위 Guard 를 찾는다.

설계 (docs/design.md §5·§9 f_unreachable·f_guard_in_callers, 근사 호출 그래프):
- 진입점: ``extends I<Name>.Stub`` 클래스(익명 Stub 포함)의 메서드 중 이름이 해당 AIDL 인터페이스에 있는 것.
  AIDL 을 못 찾은 Stub 은 ``@Override`` 메서드를 진입점으로 보되 ``entry_confidence=partial``.
- 호출 관계: 이름 기반. ``name(`` 이 나오는 파일만 파싱하고, 인자 수·receiver 타입(아는 경우)으로 좁힌다.
  메서드 참조(``Foo::name``)·리플렉션 등 따라갈 수 없는 사용은 ``unresolved`` 로 남긴다.
- Guard: 경로 위 메서드에서 다음 호출보다 앞줄의 Guard 사전 API 호출(identity_only 유형 제외) 중
  후보에 필요한 유형·제어 흐름·동작 방식이 맞는 것만 보호로 인정한다 (``guards_before`` 참고).
  진입점의 ``@EnforcePermission`` 도 인정. 이름 근사(enforce*/check*)는 ``other_checks`` 에 기록만 한다.

판정 (Candidate.reachability):
- ``resolved``  Guard 없는 진입점 경로가 하나 이상
- ``restricted`` Guard 없는 진입점 경로는 있지만, 그 진입점이 모두 호출자를 제한함
                (``@EnforcePermission``·``enforceCalling*``·``checkCallerIsSystem*`` 등이 다음 호출 앞에서 무조건 실행).
                후보가 빠뜨린 검사와 종류가 달라도 일반 앱은 그 경로로 들어올 수 없거나 권한이 필요하다.
                권한 보호 수준은 보지 않으므로 떨어뜨리지 않고 우선순위만 낮춘다
- ``guarded``   찾은 진입점 경로가 모두 Guard 를 지남 (그리고 따라가지 못한 호출이 없음)
- ``none``      호출자를 끝까지 따라갔지만 진입점이 없음 (시스템 내부 전용)
- ``unknown``   한도 초과·해석 못 한 호출 때문에 판단 보류 (필터에서 떨어뜨리지 않음)

한계: 타입 해석이 근사라 이름이 같은 다른 메서드를 호출자로 잡을 수 있다(과대 도달). 그래서 ``none`` 은
"찾을 수 있는 호출자가 모두 진입점 없이 끝남" 일 때만 낸다.
"""

from __future__ import annotations

import re
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from .guards import GuardDictionary
from .java_ast import _EXIT_TYPES, Call, Method, _simple_type, parse_methods
from .javatypes import TypeHierarchy

_AIDL_IFACE = re.compile(r"\binterface\s+(I\w+)\s*\{")
_AIDL_METHOD = re.compile(r"^\s*(?:@[\w.]+(?:\([^)]*\))?\s*)*(?:oneway\s+)?[\w.<>\[\], ?]+\s+(\w+)\s*\(", re.M)
_STUB = re.compile(r"\b(?:[\w.]*\.)?(I\w+)\.Stub\b")
_ENFORCE_ANN = re.compile(r"@(?:android\.annotation\.)?EnforcePermission\b")
_METHOD_REF = r"::\s*{name}\b"
# 진입점의 호출자 제한 헬퍼 이름 근사 (사전에 없는 경우). 결과를 버리는 문장일 때만 인정
_RESTRICT_NAME = re.compile(r"^(?:enforce\w*(?:Permission|Caller|Uid|System|Shell|Privileged|Access)\w*"
                            r"|assert\w*(?:Caller|Calling|Permission|System|Uid)\w*"
                            r"|checkCaller\w*|checkCalling\w*(?:Permission|Uid|System)\w*"
                            r"|check\w*Permission\w*)$")
# 사전에 없는 검사 헬퍼(예: enforceCallingHasAtLeastOnePermission, enforceTaskPermission) 이름 근사
_GUARD_NAME = re.compile(r"^(?:enforce|check)\w*(?:Permission|Permissions|Caller|CallingUid|CallingPackage|Access|SystemUid|System)\w*$")
# Binder·프레임워크가 직접 부르는 콜백: 호출자가 코드에 없음 → 진입점도 아니고 내부 전용도 아님
CALLBACK_ROOTS = {"handleMessage", "run", "onChange", "onReceive", "onServiceConnected", "onServiceDisconnected",
                  "binderDied", "onTransact", "accept", "apply", "call", "get", "execute", "onBootPhase",
                  "onStart", "onUserSwitching", "onUserStarting", "onUserStopping", "onUserUnlocking",
                  "createFromParcel", "newArray", "writeToParcel"}
GENERIC_TYPES = {"Object", "Runnable", "Callable", "Handler", "Callback", "Binder", "IBinder", "IInterface",
                 "DeathRecipient", "Parcelable", "Comparable", "Closeable", "AutoCloseable", "Serializable",
                 "Cloneable", "Consumer", "BiConsumer", "Supplier", "Function", "Predicate", "Thread", "Executor",
                 "ContentObserver", "BroadcastReceiver", "Service", "SystemService", "Stub"}
MAX_FANOUT = 40
SHELL_DUMP = {"dump", "doDump", "onShellCommand", "handleShellCommand", "onCommand"}


@dataclass
class Hop:
    file: str
    cls: str
    method: str
    line: int                  # 이 메서드 안에서 다음 hop 을 부르는 줄 (후보 자신은 Sink 줄)
    guards: list[str] = field(default_factory=list)          # 이 후보에 필요한 유형이고 Sink(다음 hop) 를 실제로 막는 검사
    other_checks: list[str] = field(default_factory=list)    # 있지만 보호로 인정하지 않은 검사 (유형 불일치·분기 밖·이름 근사 등)


@dataclass
class Reach:
    status: str                                   # resolved | restricted | guarded | none | unknown
    paths: list[list[Hop]] = field(default_factory=list)   # 진입점 → 후보 순
    open_paths: int = 0              # Binder 진입점까지 갔고 보호 검사 없음
    entry_guarded_paths: int = 0     # Binder 진입점까지 갔고 중간에 보호 검사 있음
    guard_stopped_paths: int = 0     # 진입점에 닿기 전에 보호 검사를 만나 탐색을 멈춤 (진입점 미확인)
    restricted_paths: int = 0        # Guard 는 없지만 진입점이 호출자를 제한함
    entry_restrictions: list[str] = field(default_factory=list)
    unresolved: list[str] = field(default_factory=list)
    visited: int = 0
    note: str = ""
    _restricted: list = field(default_factory=list, repr=False)

    def to_dict(self) -> dict:
        def hop(h: Hop) -> dict:
            return {"file": h.file, "cls": h.cls, "method": h.method, "line": h.line, "guards": h.guards,
                    "other_checks": h.other_checks}
        open_ = [p for p in self.paths if not any(h.guards for h in p) and p not in self._restricted]
        best = (open_ or self.paths or [[]])[0]
        return {"status": self.status, "call_path": [hop(h) for h in best],
                "present_guards": sorted({g for p in self.paths for h in p for g in h.guards}),
                "entry_paths": self.open_paths + self.entry_guarded_paths + self.restricted_paths,
                "restricted_paths": self.restricted_paths, "entry_restrictions": sorted(set(self.entry_restrictions))[:5],
                "open_paths": self.open_paths, "entry_guarded_paths": self.entry_guarded_paths,
                "guard_stopped_paths": self.guard_stopped_paths, "unresolved": self.unresolved[:10],
                "visited": self.visited, "note": self.note,
                # 논리 필터(aosp1day/filter.py)가 경로마다 호출자 제한을 다시 보도록 전부 남긴다 (각 20개까지)
                "open_routes": [[hop(h) for h in r] for r in open_[:20]],
                "restricted_routes": [[hop(h) for h in r] for r in self._restricted[:20]]}


class AidlIndex:
    """AIDL 인터페이스 이름 → 메서드 이름 집합 (+ 이름별 인자 개수)."""

    def __init__(self, root: Path, globs: list[str]) -> None:
        self.methods: dict[str, set[str]] = {}
        self.arity: dict[tuple[str, str], set[int]] = {}
        self.sigs: dict[tuple[str, str], set[tuple[str, ...]]] = {}
        for g in globs:
            for p in root.glob(g):
                try:
                    text = p.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    continue
                text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
                text = re.sub(r"//[^\n]*", "", text)
                for m in _AIDL_IFACE.finditer(text):
                    body = text[m.end():]
                    depth, end = 1, 0
                    for i, ch in enumerate(body):
                        depth += ch == "{"
                        depth -= ch == "}"
                        if depth == 0:
                            end = i
                            break
                    for x in _AIDL_METHOD.finditer(body[:end]):
                        self.methods.setdefault(m.group(1), set()).add(x.group(1))
                        types = _aidl_param_types(body[x.end():end])
                        self.arity.setdefault((m.group(1), x.group(1)), set()).add(len(types))
                        self.sigs.setdefault((m.group(1), x.group(1)), set()).add(types)

    def has(self, iface: str, name: str, argc: int) -> bool:
        return name in self.methods.get(iface, ()) and argc in self.arity.get((iface, name), {argc})


def norm_type(t: str) -> str:
    """AIDL·Java 파라미터 타입을 비교용으로 정규화: 방향·어노테이션·final·제네릭·패키지 제거."""
    t = re.sub(r"@[\w.]+(\([^)]*\))?\s*", "", t)
    t = re.sub(r"\b(?:in|out|inout|final)\s+", "", t.strip())
    while re.search(r"<[^<>]*>", t):
        t = re.sub(r"<[^<>]*>", "", t)
    t = t.replace(" ", "")
    arr = t.count("[]") + (3 if t.endswith("...") else 0)
    base = t.replace("[]", "").replace("...", "").split(".")[-1]
    return base + "[]" * (1 if arr else 0)


def _aidl_param_types(rest: str) -> tuple[str, ...]:
    """'(' 바로 뒤부터 짝 맞는 ')' 까지 최상위 쉼표로 나눈 파라미터 타입."""
    depth, buf, parts = 1, [], []
    for ch in rest:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
            if depth == 0:
                break
        if ch == "," and depth == 1:
            parts.append("".join(buf)); buf = []
            continue
        buf.append(ch)
    parts.append("".join(buf))
    out = []
    for prm in (x.strip() for x in parts):
        if not prm:
            continue
        prm = re.sub(r"@[\w.]+(\([^)]*\))?\s*", "", prm).strip()
        toks = prm.rsplit(None, 1)           # "in Map<K, V> name" → 타입, 이름
        out.append(norm_type(toks[0] if len(toks) == 2 else prm))
    return tuple(out)


def _aidl_args(rest: str) -> int:
    """'(' 바로 뒤부터 짝 맞는 ')' 까지 최상위 쉼표로 인자 수를 센다."""
    depth, buf = 1, []
    for ch in rest:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
            if depth == 0:
                break
        buf.append(ch if depth == 1 else " ")
    inner = "".join(buf).strip()
    return 0 if not inner else inner.count(",") + 1


def _class_headers(m: Method) -> list[str]:
    out, n, src = [], m.node.parent, m.source
    while n is not None:
        if n.type in ("class_declaration", "enum_declaration", "record_declaration", "interface_declaration"):
            body = n.child_by_field_name("body")
            out.append(src[n.start_byte:(body.start_byte if body else n.end_byte)].decode("utf-8", "replace"))
        elif n.type == "object_creation_expression":
            t = n.child_by_field_name("type")
            out.append("new " + src[t.start_byte:t.end_byte].decode("utf-8", "replace"))
        n = n.parent
    return out


def _modifiers(m: Method) -> str:
    for c in m.node.children:
        if c.type == "modifiers":
            return m.source[c.start_byte:c.end_byte].decode("utf-8", "replace")
    return ""


class ReachAnalyzer:
    def __init__(self, root: Path | str, *, scan_globs: list[str], aidl_globs: list[str],
                 guards: GuardDictionary | None = None, max_depth: int = 8, max_nodes: int = 400,
                 time_budget: float = 40.0) -> None:
        self.root = Path(root)
        self.aidl = AidlIndex(self.root, aidl_globs)
        self.guards = guards or GuardDictionary.load()
        self.hier = TypeHierarchy([self.root])
        self.max_depth, self.max_nodes, self.time_budget = max_depth, max_nodes, time_budget
        self.files = sorted({p for g in scan_globs for p in self.root.glob(g)
                             if p.suffix == ".java" and not re.search(r"/(tests?|testing)/|Test\w*\.java$", str(p))})
        self._text: dict[Path, str] = {}
        self._methods: dict[Path, list[Method]] = {}
        self._users: dict[str, list[Path]] = {}

    # ---- 색인 ----
    def _src(self, p: Path) -> str:
        if p not in self._text:
            try:
                self._text[p] = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                self._text[p] = ""
        return self._text[p]

    def methods(self, p: Path) -> list[Method]:
        if p not in self._methods:
            try:
                self._methods[p] = parse_methods(p, str(p.relative_to(self.root)))
            except Exception:  # noqa: BLE001 - 파싱 실패 파일은 비움
                self._methods[p] = []
        return self._methods[p]

    def users(self, name: str) -> list[Path]:
        """``name(`` 또는 ``::name`` 이 나오는 파일."""
        if name not in self._users:
            pat = re.compile(rf"(?:\b{re.escape(name)}\s*\(|::\s*{re.escape(name)}\b)")
            self._users[name] = [p for p in self.files if name in self._src(p) and pat.search(self._src(p))]
        return self._users[name]

    # ---- 진입점 ----
    def entry_info(self, m: Method) -> tuple[bool, str]:
        """(진입점인가, 근거). 메서드가 직접 속한 클래스(가장 안쪽)가 Stub 이어야 한다."""
        heads = _class_headers(m)
        if not heads:
            return False, ""
        stub = _STUB.search(heads[0])
        if not stub:
            return False, ""
        iface = stub.group(1)
        if iface in self.aidl.methods:
            if not self.aidl.has(iface, m.name, len(m.params)):
                return False, f"{iface}.aidl"
            # 이름·인자 수가 같은 오버로드가 여럿이면 타입으로 고른다. 타입이 정확히 맞는 형제가 따로 있을 때만 제외
            want = self.aidl.sigs.get((iface, m.name), set())
            mine = tuple(norm_type(t) for t, _ in m.params)
            if mine not in want:
                sib = [x for x in self.methods(self.root / m.file) if x is not m and x.cls == m.cls
                       and x.name == m.name and tuple(norm_type(t) for t, _ in x.params) in want]
                if sib:
                    return False, f"{iface}.aidl (타입이 맞는 다른 오버로드 있음)"
            return True, f"{iface}.aidl"
        return ("@Override" in _modifiers(m) and m.name not in SHELL_DUMP), f"{iface}.Stub(aidl 없음)"

    # ---- Guard ----
    def guards_before(self, m: Method, line: int, required: set[str] | None = None) -> tuple[list[str], list[str]]:
        """(보호로 인정한 검사, 인정하지 않은 검사). line 은 Sink 또는 다음 hop 을 부르는 줄.

        보호로 인정하는 조건 (#65 리뷰)
          - Guard 사전 유형이 required 와 겹침 (required=None 이면 사전 유형 아무거나, 빈 집합이면 인정 안 함)
          - 이름 근사(enforce*/check*)는 기록만 하고 인정하지 않음
          - 제어 흐름: 검사 호출을 감싼 가장 가까운 블록이 line 을 포함 (다른 분기·람다·내부 클래스면 제외).
          - 동작 방식(#58 GuardDictionary.behavior, #65 2차 리뷰)
            throws: 문장으로 Sink 앞에서 실행되면 인정
            조건식 안(returns_result·UID 비교): 거부일 때 return/throw 하거나, 허용일 때만 Sink 가 then 안에 있을 때 인정.
              방향을 모르면 불인정
            returns_result 를 버리거나 변수에 담기만 함: 불인정
            sanitizer/returns_value: 인자와 Sink 인자가 연결될 때만 인정
            unknown·선언 없음: 불인정 (other_checks 에 근거만 기록)
          - 값 검사형(PERMISSION·APP_OPS·CALLER_UID 외)은 검사 인자와 line 의 호출 인자가 같은 변수를 공유해야 함
        """
        ok, other = [], []
        if _ENFORCE_ANN.search(_modifiers(m)):
            (ok if required is None or "PERMISSION" in required else other).append("@EnforcePermission")
        nodes = _invocations(m)
        link = _idents_at(m, line)
        for c in m.calls():
            if c.line >= line:
                continue
            types = {t for t in self.guards.match(c) if not self.guards.is_identity_only(t)}
            if types and self.guards.is_noise(c):
                continue
            if not types:
                if _GUARD_NAME.match(c.name):
                    other.append(f"{c.name}:이름근사@{c.line}")
                continue
            tag = f"{c.name}:{'/'.join(sorted(types))}@{c.line}"
            hit = types if required is None else types & required
            if not hit:
                other.append(tag + "(유형 불일치)")
                continue
            node = next((n for n in nodes if n[0] == c.name and n[1] == c.line), None)
            ctx = _guard_ctx(node[2], line, m.source) if node is not None else None
            if ctx is None:
                other.append(tag + "(분기 밖)")
                continue
            beh = self.guards.behavior(c)
            mode, effect = beh.get("mode", "unknown"), beh.get("effect", "unknown")
            if c.in_condition:
                # 검사 결과로 분기: 거부일 때 빠져나가거나(deny + early exit), 허용일 때만 Sink 를 실행(allow + then 안)
                d = _direction(ctx["cond"], c.name)
                if not d:
                    other.append(tag + "(조건 방향 불명)")
                    continue
                if not ((d == "deny" and ctx["early_exit"]) or (d == "allow" and ctx["in_then"])):
                    other.append(tag + "(조건 방향이 Sink 를 막지 않음)")
                    continue
            elif ctx["cond"]:
                other.append(tag + "(분기 밖)")
                continue
            elif effect == "throws":
                pass                                         # 실패하면 예외: Sink 앞에서 실행되면 보호
            elif effect == "returns_result":
                other.append(tag + ("(반환값 버림)" if c.used_as == "statement" else "(결과 변수 추적 안 함)"))
                continue
            elif mode == "sanitizer" and effect == "returns_value":
                # 정제 결과(반환값을 받은 변수와 단순 별칭)가 Sink 에 쓰여야 보호 (#65 3차 리뷰). 입력 인자 비교는 쓰지 않음
                outs = _assigned_aliases(m, c, line)
                if not outs:
                    other.append(tag + "(정제 결과를 변수로 받지 않음)")
                    continue
                if not (outs & link):
                    other.append(tag + "(정제 결과가 Sink 에 쓰이지 않음)")
                    continue
                ok.append(tag)
                continue
            else:
                other.append(tag + f"(동작 불명 {mode}/{effect})")
                continue
            if not (hit & ACCESS_TYPES) and not (_idents(c.args) & link):
                other.append(tag + "(인자 연결 없음)")
                continue
            ok.append(tag)
        return ok, other

    def entry_restriction(self, m: Method, line: int) -> list[str]:
        """진입점 m 이 호출자를 제한하는 근거. line(다음 hop·Sink 호출) 앞에서 분기 없이 실행되는 것만.

        - ``@EnforcePermission``
        - Guard 사전의 PERMISSION·CALLER_UID 유형 중 실패 시 예외(throws)인 호출
        - 이름이 ``enforce*``·``assert*Caller*``·``checkCaller*``·``checkCalling*``·``check*Permission*`` 이고
          결과를 버리는 문장 (실패 시 예외로 보는 관례. android17 은 ``assertCallerIsSystemOrSystemUiOrShell`` 처럼 바뀜)
        """
        why = []
        if _ENFORCE_ANN.search(_modifiers(m)):
            why.append("@EnforcePermission")
        nodes = _invocations(m)
        for c in m.calls():
            if c.line >= line or c.in_condition or c.used_as != "statement":
                continue
            node = next((n for n in nodes if n[0] == c.name and n[1] == c.line), None)
            ctx = _guard_ctx(node[2], line, m.source) if node is not None else None
            if ctx is None or ctx["cond"]:
                continue
            types = {t for t in self.guards.match(c) if not self.guards.is_identity_only(t)}
            if types & {"PERMISSION", "CALLER_UID"} and self.guards.behavior(c).get("effect") == "throws":
                why.append(f"{c.name}@{c.line}")
            elif not types and _RESTRICT_NAME.match(c.name):
                why.append(f"{c.name}:이름근사@{c.line}")
        return why

    # ---- 호출자 ----
    def _receiver_ok(self, recv_type: str, target_cls: str) -> bool:
        if not recv_type:
            return True
        simple = target_cls.split(".")[-1]
        if recv_type == simple:
            return True
        sub, _ = self.hier.is_subtype(simple, recv_type)     # 인터페이스·상위 타입으로 부름
        if sub is not False:
            return True
        sup, _ = self.hier.is_subtype(recv_type, simple)
        return sup is True

    def _type_names(self, m: Method) -> set[str]:
        """호출자 파일이 적어야 하는 타입 이름. 상위 타입은 메서드가 오버라이드(@Override)일 때만 (그 타입으로 부를 수 있음)."""
        names = {x for x in m.cls.split(".") if x and not x.startswith("new ") and "#" not in x}
        simple = m.simple_cls
        if simple and "@Override" in _modifiers(m):
            anc, _ = self.hier.ancestors(simple)
            names |= {a for a in anc if a not in GENERIC_TYPES}
        return names - GENERIC_TYPES

    def callers(self, m: Method) -> tuple[list[tuple[Method, int]], list[str]]:
        out, unresolved = [], []
        argc = len(m.params)
        varargs = bool(m.params) and m.params[-1][0].endswith("...")
        is_ctor = m.name == m.simple_cls
        tnames = self._type_names(m)
        for p in self.users(m.name):
            src = self._src(p)
            rel = str(p.relative_to(self.root))
            # 다른 파일의 호출자는 대상 클래스나 그 상위 타입 이름을 코드에 적어야 받을 객체를 가질 수 있음
            if rel != m.file and not any(re.search(rf"\b{re.escape(t)}\b", src) for t in tnames):
                # 타입 이름이 없어도 체인 호출(a.getX().name(...))이면 받는 객체 타입을 모름 → 판단 보류
                if re.search(rf"\)\s*\.\s*{re.escape(m.name)}\s*\(", src):
                    unresolved.append(f"{rel}: 체인 호출 .{m.name}(")
                continue
            if re.search(_METHOD_REF.format(name=re.escape(m.name)), src):
                unresolved.append(f"{p.relative_to(self.root)}: ::{m.name} (메서드 참조)")
            for caller in self.methods(p):
                for c in (caller.creations() if is_ctor else caller.calls()):
                    if (c.name.split()[-1].split(".")[-1] if is_ctor else c.name) != m.name:
                        continue
                    if not (len(c.args) == argc or (varargs and len(c.args) >= argc - 1)):
                        continue
                    same_body = caller.file == m.file and caller.start_line == m.start_line
                    if same_body:
                        continue                        # 재귀
                    if not is_ctor and c.receiver in ("", "this", "super") and caller.file != m.file:
                        # 받는 쪽 없이 다른 파일에서 부르면 상속 관계(extends 대상 클래스)일 때만
                        if not re.search(rf"\b{re.escape(m.simple_cls)}\b", " ".join(_class_headers(caller))):
                            continue
                    if not is_ctor and not self._receiver_ok(c.receiver_type, m.cls):
                        continue
                    out.append((caller, c.line))
        return out, unresolved

    # ---- 탐색 ----
    def analyze(self, file: str, method_key: str, sink_line: int, required: set[str] | None = None) -> Reach:
        """required: 이 후보를 막는 Guard 유형 (규칙의 missing_check). None 이면 사전 유형 아무거나."""
        p = self.root / file
        target = next((m for m in self.methods(p) if m.start_line <= sink_line <= m.end_line
                       and (m.signature == method_key or m.name == method_key.split("(")[0])), None)
        if target is None:
            return Reach("unknown", note="후보 메서드를 트리에서 찾지 못함")
        start = Hop(target.file, target.cls, target.signature, sink_line, *self.guards_before(target, sink_line, required))
        q: deque[tuple[Method, list[Hop], int]] = deque([(target, [start], 0)])
        seen: set[tuple[str, int]] = {(target.file, target.start_line)}      # 위로 펼친 메서드
        seen_sites: set[tuple[str, int, int]] = set()                        # 확인한 호출 지점
        res = Reach("none")
        dead_end_unknown = False
        t0 = time.monotonic()
        while q:
            m, path, depth = q.popleft()
            is_entry, why = self.entry_info(m)
            if is_entry:
                route = list(reversed(path))
                res.paths.append(route)
                if any(h.guards for h in route):
                    res.entry_guarded_paths += 1
                else:
                    why_r = self.entry_restriction(m, path[-1].line)
                    if why_r:
                        res.restricted_paths += 1
                        res.entry_restrictions.extend(why_r)
                        res._restricted.append(route)
                    else:
                        res.open_paths += 1
                continue
            if m.name in SHELL_DUMP:
                continue                                    # 셸·dump 전용 경로는 앱 진입점이 아님
            if depth >= self.max_depth or res.visited >= self.max_nodes or time.monotonic() - t0 > self.time_budget:
                dead_end_unknown = True
                res.unresolved.append(f"한도 초과: {m.cls}.{m.name}")
                continue
            if m.name in CALLBACK_ROOTS:
                dead_end_unknown = True
                res.unresolved.append(f"외부 콜백: {m.cls}.{m.name}")
                continue
            cs, unres = self.callers(m)
            res.unresolved.extend(unres)
            if len(cs) > MAX_FANOUT:
                dead_end_unknown = True
                res.unresolved.append(f"호출자 {len(cs)}개 초과: {m.cls}.{m.name}")
                continue
            if not cs:
                if m.name in CALLBACK_ROOTS or "@Override" in _modifiers(m):
                    dead_end_unknown = dead_end_unknown or m.name not in SHELL_DUMP
                    res.unresolved.append(f"외부 콜백·오버라이드: {m.cls}.{m.name}")
                continue
            for caller, line in cs:
                # 같은 호출자 안의 호출 지점마다 따로 본다 (#65 4차 리뷰: 보호된 호출과 열린 호출이 함께 있을 수 있음)
                site = (caller.file, caller.start_line, line)
                if site in seen_sites:
                    continue
                seen_sites.add(site)
                res.visited += 1
                hop = Hop(caller.file, caller.cls, caller.signature, line, *self.guards_before(caller, line, required))
                if hop.guards:
                    # 이 호출자에서 이미 막힘: 진입점까지는 확인하지 않고 guard_stopped 로 따로 기록
                    is_entry, _ = self.entry_info(caller)
                    res.paths.append(list(reversed(path + [hop])))
                    if is_entry:
                        res.entry_guarded_paths += 1
                    else:
                        res.guard_stopped_paths += 1
                    continue
                key = (caller.file, caller.start_line)
                if key in seen:
                    continue            # 열린 호출 지점으로 이미 위로 따라간 호출자는 다시 펼치지 않음
                seen.add(key)
                q.append((caller, path + [hop], depth + 1))
        res.paths.sort(key=lambda r: (any(h.guards for h in r), len(r)))
        if res.open_paths:
            res.status = "resolved"
        elif res.unresolved or dead_end_unknown:
            res.status = "unknown"
        elif res.restricted_paths:
            res.status = "restricted"
        elif res.entry_guarded_paths or res.guard_stopped_paths:
            res.status = "guarded"
        else:
            res.status = "none"
        return res


# 호출자 신원만으로 판정하는 검사: Sink 인자와 연결될 필요 없음
ACCESS_TYPES = {"PERMISSION", "APP_OPS", "CALLER_UID"}
_NOT_IDENT = {"this", "null", "true", "false", "new", "mContext", "getContext", "Binder", "UserHandle",
              "Manifest", "permission", "android", "PackageManager", "PERMISSION_GRANTED", "TAG"}


def _invocations(m: Method) -> list[tuple[str, int, object]]:
    out, stack = [], [m.node]
    while stack:
        n = stack.pop()
        if n.type == "method_invocation":
            nm = n.child_by_field_name("name")
            if nm is not None:
                out.append((m.source[nm.start_byte:nm.end_byte].decode("utf-8", "replace"), n.start_point[0] + 1, n))
        stack.extend(n.children)
    return out


def _guard_ctx(node, line: int, src: bytes) -> dict | None:
    """검사 호출과 line 의 제어 흐름 관계 (근사). 람다·내부 클래스 안이거나 감싼 블록이 line 을 포함하지 않으면 None.

    반환: cond (검사가 들어 있는 if 조건식 원문, 없으면 ""), in_then (line 이 그 if 의 then 안),
          early_exit (then 이 return/throw/continue/break 로 끝남)
    """
    cond_if, n = None, node.parent
    while n is not None:
        if n.type in ("lambda_expression", "class_body", "object_creation_expression"):
            return None
        if n.type == "if_statement" and cond_if is None:
            c = n.child_by_field_name("condition")
            if c is not None and c.start_byte <= node.start_byte < c.end_byte:
                cond_if = n
        if n.type in ("block", "switch_block_statement_group", "constructor_body"):
            if not (n.start_point[0] + 1 <= line <= n.end_point[0] + 1):
                return None
            break
        n = n.parent
    if n is None:
        return None
    if cond_if is None:
        return {"cond": "", "in_then": False, "early_exit": False}
    then = cond_if.child_by_field_name("consequence")
    c = cond_if.child_by_field_name("condition")
    last = then.named_children[-1] if then is not None and then.type == "block" and then.named_children else then
    return {"cond": src[c.start_byte:c.end_byte].decode("utf-8", "replace") if c is not None else "",
            "in_then": then is not None and then.start_point[0] + 1 <= line <= then.end_point[0] + 1,
            "early_exit": last is not None and last.type in _EXIT_TYPES}


_DENY = re.compile(r"!=\s*(?:\w+\.)*PERMISSION_GRANTED|==\s*(?:\w+\.)*PERMISSION_DENIED|"
                   r"(?:\w+\.)*PERMISSION_GRANTED\s*!=|(?:\w+\.)*PERMISSION_DENIED\s*==")
_ALLOW = re.compile(r"==\s*(?:\w+\.)*PERMISSION_GRANTED|!=\s*(?:\w+\.)*PERMISSION_DENIED|"
                    r"(?:\w+\.)*PERMISSION_GRANTED\s*==|(?:\w+\.)*PERMISSION_DENIED\s*!=")


def _direction(cond: str, name: str) -> str:
    """조건식에서 검사 호출이 든 부분이 '거부일 때 참'(deny)인지 '허용일 때 참'(allow)인지. 모르면 ""."""
    if re.search(r"!\s*\(", cond) and re.search(r"&&|\|\|", cond):
        # !( … && … ) / !( … || … ) 처럼 부정 괄호와 논리 연산이 섞이면 나눠 볼 수 없어 방향 불명 (#65 6차 리뷰)
        return ""
    parts = [x for x in re.split(r"&&|\|\|", cond) if re.search(rf"\b{re.escape(name)}\s*\(", x)]
    if len(parts) != 1:
        return ""
    seg = re.sub(r"\s+", " ", parts[0].strip().strip("()").strip())
    outer = re.match(r"^!\s*\((.*)$", seg)
    if outer and re.search(r"(==|!=|<|>)", outer.group(1)):
        # !(비교식) 은 비교식의 방향을 뒤집는다 (#65 5차 리뷰)
        d = _direction(outer.group(1), name)
        return {"deny": "allow", "allow": "deny"}.get(d, "")
    if _DENY.search(seg):
        return "deny"
    if _ALLOW.search(seg):
        return "allow"
    if re.search(r"(==|!=|<|>)", seg):
        # UID 등 값 비교: != 면 '다를 때(=거부) 참', == 면 '같을 때(=허용) 참' 으로 본다
        if "!=" in seg and "==" not in seg:
            return "deny"
        if "==" in seg and "!=" not in seg:
            return "allow"
        return ""
    negated = re.match(rf"^!\s*\(?\s*(?:[\w.]+\.)?{re.escape(name)}\s*\(", seg)
    return "deny" if negated else ("allow" if re.match(rf"^(?:[\w.]+\.)?{re.escape(name)}\s*\(", seg) else "")


def _assigned_aliases(m: Method, c, line: int) -> set[str]:
    """`x = guard(...)` 로 받은 변수 x 와, line 전까지 `y = x;` 로 만든 단순 별칭들. 다른 값으로 재대입된 이름은 뺀다."""
    src = m.source.decode("utf-8", "replace").splitlines()      # m.source = 파일 전체
    first = 1
    text = src[c.line - first] if 0 <= c.line - first < len(src) else ""
    mm = re.search(rf"\b([A-Za-z_]\w*)\s*=(?!=)[^;]*\b{re.escape(c.name)}\s*\(", text)
    if not mm:
        return set()
    names = {mm.group(1)}
    for i in range(c.line + 1, line):
        t = src[i - first] if 0 <= i - first < len(src) else ""
        a = re.match(r"\s*(?:final\s+)?(?:[\w.<>\[\]]+\s+)?([A-Za-z_]\w*)\s*=(?!=)\s*([A-Za-z_]\w*)\s*;\s*$", t)
        alias = a.group(1) if a and a.group(2) in names else None
        # 줄 어디서든 대입·복합 대입·증감이 보이면 정제 결과로 보지 않음 (if 안 대입, 여러 줄 대입, +=, ++ 등, #65 6차 리뷰)
        for n in list(names):
            if n != alias and _modified(n, t):
                names.discard(n)
        if alias:
            names.add(alias)
    return names


def _modified(name: str, text: str) -> bool:
    """text 에서 name 에 대입(=, +=, <<= 등)하거나 증감(++, --)하는지. 비교(==)는 제외."""
    n = re.escape(name)
    return bool(re.search(rf"(?<![\w.])\b{n}\s*(?:[-+*/%&|^]|<<|>>>?)?=(?!=)", text)
                or re.search(rf"(?:\+\+|--)\s*{n}\b|(?<![\w.])\b{n}\s*(?:\+\+|--)", text))


def _idents(args: list[str]) -> set[str]:
    out = set()
    for a in args:
        out |= {x for x in re.findall(r"\b[A-Za-z_]\w*\b", a) if x not in _NOT_IDENT and not x.isupper()}
    return out


def _idents_at(m: Method, line: int) -> set[str]:
    return _idents([a for c in m.calls() if c.line == line for a in c.args]) | \
        _idents([a for c in m.creations() if c.line == line for a in c.args])


DROP_STATUSES = ("none", "guarded")


def required_guards(c: dict) -> set[str]:
    """후보를 막는 Guard 유형. perm_guard 규칙의 missing_check.guard_types. 그 밖(사전 조건·API 교체)은 빈 집합:
    권한 검사가 있어도 그 후보를 막는 것으로 보지 않는다."""
    mc = c.get("missing_check") or {}
    if isinstance(mc, dict) and mc.get("kind") == "guard":
        return set(mc.get("guard_types") or [])
    return set()


def annotate(candidates: list[dict], analyzer: "ReachAnalyzer", *, drop: bool = False,
             log=None) -> tuple[list[dict], dict]:
    """M3. 후보마다 reachability·call_path·present_guards 를 채운다.

    drop=True 면 앱 진입점까지 가는 길이 없거나(none) 모든 길에 권한 검사가 있는(guarded) 후보를 뺀다.
    판단 못 한 후보(unknown)는 남긴다 (미탐을 만들지 않기 위해).
    """
    kept, stats = [], {"resolved": 0, "restricted": 0, "guarded": 0, "none": 0, "unknown": 0, "dropped": 0}
    for c in candidates:
        r = analyzer.analyze(c["file"], c.get("method", ""), int(c.get("line") or 0),
                             required=required_guards(c)).to_dict()
        c = dict(c)
        c["reachability"] = r["status"]
        c["call_path"] = r["call_path"]
        c["present_guards"] = r["present_guards"]
        c.setdefault("filters", {})
        c["filters"] = dict(c["filters"], reach={k: r[k] for k in (
            "entry_paths", "open_paths", "restricted_paths", "entry_restrictions", "entry_guarded_paths",
            "guard_stopped_paths", "unresolved", "visited", "note", "open_routes", "restricted_routes")})
        stats[r["status"]] = stats.get(r["status"], 0) + 1
        if log:
            log(f"[reach] {c.get('cve_id', '')} {c.get('cls', '')}.{c.get('method', '')} -> {r['status']}")
        if drop and r["status"] in DROP_STATUSES:
            stats["dropped"] += 1
            continue
        kept.append(c)
    return kept, stats
