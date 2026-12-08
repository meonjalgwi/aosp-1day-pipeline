"""M3 도달성 분석: 후보 메서드에서 호출자를 거꾸로 따라가 Binder 진입점과 경로 위 Guard 를 찾는다.

설계 (docs/design.md §5·§9 f_unreachable·f_guard_in_callers, 근사 호출 그래프):
- 진입점: ``extends I<Name>.Stub`` 클래스(익명 Stub 포함)의 메서드 중 이름이 해당 AIDL 인터페이스에 있는 것.
  AIDL 을 못 찾은 Stub 은 ``@Override`` 메서드를 진입점으로 보되 ``entry_confidence=partial``.
- 호출 관계: 이름 기반. ``name(`` 이 나오는 파일만 파싱하고, 인자 수·receiver 타입(아는 경우)으로 좁힌다.
  메서드 참조(``Foo::name``)·리플렉션 등 따라갈 수 없는 사용은 ``unresolved`` 로 남긴다.
- Guard: 경로 위 메서드에서 다음 호출보다 **앞줄**에 Guard 사전 API 호출(identity_only 유형 제외)이 있거나,
  진입점에 ``@EnforcePermission`` 이 있으면 그 경로는 guarded.

판정 (Candidate.reachability):
- ``resolved``  Guard 없는 진입점 경로가 하나 이상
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
from .java_ast import Method, parse_methods
from .javatypes import TypeHierarchy

_AIDL_IFACE = re.compile(r"\binterface\s+(I\w+)\s*\{")
_AIDL_METHOD = re.compile(r"^\s*(?:@[\w.]+(?:\([^)]*\))?\s*)*(?:oneway\s+)?[\w.<>\[\], ?]+\s+(\w+)\s*\(", re.M)
_STUB = re.compile(r"\b(?:[\w.]*\.)?(I\w+)\.Stub\b")
_ENFORCE_ANN = re.compile(r"@(?:android\.annotation\.)?EnforcePermission\b")
_METHOD_REF = r"::\s*{name}\b"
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
    guards: list[str] = field(default_factory=list)


@dataclass
class Reach:
    status: str                                   # resolved | guarded | none | unknown
    paths: list[list[Hop]] = field(default_factory=list)   # 진입점 → 후보 순
    guarded_paths: int = 0
    open_paths: int = 0
    unresolved: list[str] = field(default_factory=list)
    visited: int = 0
    note: str = ""

    def to_dict(self) -> dict:
        def hop(h: Hop) -> dict:
            return {"file": h.file, "cls": h.cls, "method": h.method, "line": h.line, "guards": h.guards}
        open_ = [p for p in self.paths if not any(h.guards for h in p)]
        best = (open_ or self.paths or [[]])[0]
        return {"status": self.status, "call_path": [hop(h) for h in best],
                "present_guards": sorted({g for p in self.paths for h in p for g in h.guards}),
                "entry_paths": len(self.paths), "guarded_paths": self.guarded_paths,
                "open_paths": self.open_paths, "unresolved": self.unresolved[:10],
                "visited": self.visited, "note": self.note}


class AidlIndex:
    """AIDL 인터페이스 이름 → 메서드 이름 집합 (+ 이름별 인자 개수)."""

    def __init__(self, root: Path, globs: list[str]) -> None:
        self.methods: dict[str, set[str]] = {}
        self.arity: dict[tuple[str, str], set[int]] = {}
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
                        args = _aidl_args(body[x.end():end])
                        self.arity.setdefault((m.group(1), x.group(1)), set()).add(args)

    def has(self, iface: str, name: str, argc: int) -> bool:
        return name in self.methods.get(iface, ()) and argc in self.arity.get((iface, name), {argc})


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
            return self.aidl.has(iface, m.name, len(m.params)), f"{iface}.aidl"
        return ("@Override" in _modifiers(m) and m.name not in SHELL_DUMP), f"{iface}.Stub(aidl 없음)"

    # ---- Guard ----
    def guards_before(self, m: Method, line: int) -> list[str]:
        out = []
        if _ENFORCE_ANN.search(_modifiers(m)):
            out.append("@EnforcePermission")
        for c in m.calls():
            if c.line >= line:
                continue
            types = [t for t in self.guards.match(c) if not self.guards.is_identity_only(t)]
            if types and not self.guards.is_noise(c):
                out.append(f"{c.name}:{'/'.join(sorted(types))}@{c.line}")
            elif not types and _GUARD_NAME.match(c.name):
                out.append(f"{c.name}:이름근사@{c.line}")
        return out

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
    def analyze(self, file: str, method_key: str, sink_line: int) -> Reach:
        p = self.root / file
        target = next((m for m in self.methods(p) if m.start_line <= sink_line <= m.end_line
                       and (m.signature == method_key or m.name == method_key.split("(")[0])), None)
        if target is None:
            return Reach("unknown", note="후보 메서드를 트리에서 찾지 못함")
        start = Hop(target.file, target.cls, target.signature, sink_line, self.guards_before(target, sink_line))
        q: deque[tuple[Method, list[Hop], int]] = deque([(target, [start], 0)])
        seen: set[tuple[str, int]] = {(target.file, target.start_line)}
        res = Reach("none")
        dead_end_unknown = False
        t0 = time.monotonic()
        while q:
            m, path, depth = q.popleft()
            is_entry, why = self.entry_info(m)
            if is_entry:
                route = list(reversed(path))
                route[0].guards = route[0].guards or self.guards_before(m, path[-1].line)
                res.paths.append(route)
                if any(h.guards for h in route):
                    res.guarded_paths += 1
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
                key = (caller.file, caller.start_line)
                if key in seen:
                    continue
                seen.add(key)
                res.visited += 1
                hop = Hop(caller.file, caller.cls, caller.signature, line, self.guards_before(caller, line))
                if hop.guards:
                    # 이 호출자에서 이미 막힘: 위로 더 갈 필요 없이 guarded 경로로 기록
                    res.paths.append(list(reversed(path + [hop])))
                    res.guarded_paths += 1
                    continue
                q.append((caller, path + [hop], depth + 1))
        res.paths.sort(key=lambda r: (any(h.guards for h in r), len(r)))
        if res.open_paths:
            res.status = "resolved"
        elif res.unresolved or dead_end_unknown:
            res.status = "unknown"
        elif res.guarded_paths:
            res.status = "guarded"
        else:
            res.status = "none"
        return res


DROP_STATUSES = ("none", "guarded")


def annotate(candidates: list[dict], analyzer: "ReachAnalyzer", *, drop: bool = False,
             log=None) -> tuple[list[dict], dict]:
    """M3. 후보마다 reachability·call_path·present_guards 를 채운다.

    drop=True 면 앱 진입점까지 가는 길이 없거나(none) 모든 길에 권한 검사가 있는(guarded) 후보를 뺀다.
    판단 못 한 후보(unknown)는 남긴다 (미탐을 만들지 않기 위해).
    """
    kept, stats = [], {"resolved": 0, "guarded": 0, "none": 0, "unknown": 0, "dropped": 0}
    for c in candidates:
        r = analyzer.analyze(c["file"], c.get("method", ""), int(c.get("line") or 0)).to_dict()
        c = dict(c)
        c["reachability"] = r["status"]
        c["call_path"] = r["call_path"]
        c["present_guards"] = r["present_guards"]
        c.setdefault("filters", {})
        c["filters"] = dict(c["filters"], reach={k: r[k] for k in ("entry_paths", "guarded_paths", "open_paths",
                                                                   "unresolved", "visited", "note")})
        stats[r["status"]] = stats.get(r["status"], 0) + 1
        if log:
            log(f"[reach] {c.get('cve_id', '')} {c.get('cls', '')}.{c.get('method', '')} -> {r['status']}")
        if drop and r["status"] in DROP_STATUSES:
            stats["dropped"] += 1
            continue
        kept.append(c)
    return kept, stats
