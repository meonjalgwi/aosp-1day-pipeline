"""M8 동적 확인 계획: 후보 -> Binder 호출 계획 (probes.json).

대상: 타입 없이 Parcelable 을 읽는 후보 (api_usage, readParcelable 계열).
원리 (docs/avd-verify.md):
  1. 후보가 있는 Parcel 생성자(또는 createFromParcel)에서 후보 줄 앞까지 Parcel 을 읽는 순서를 소스에서 뽑아,
     같은 순서로 0·null 을 쓰는 "앞부분" 을 만든다 (조건 분기는 0 을 넣었을 때 가는 쪽을 따라감).
  2. 그 Parcelable 을 'in' 인자로 직접 받는 AIDL 메서드를 찾아, 앞 인자도 같은 방식(0·null)으로 채운다.
     생성된 스텁은 모든 인자를 먼저 풀고 나서 구현을 부르므로, 후보 줄은 권한 검사 전에 실행된다.
  3. 후보 자리에 해 없는 이물 객체(android.graphics.Rect)를 넣는 B 와 대조군 Z(잘못된 토큰)·N(null)·A(앱 안 타입 지정 읽기)를 만든다.
판정은 judge.py 가 미리 정한 기준으로만 한다.
"""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from ..analysis.java_ast import parse_methods
from .aidl import AidlInterface, AidlMethod, load_interfaces, methods_taking

TARGET_APIS = {"readParcelable", "readParcelableArray", "readParcelableList", "readParcelableCreator"}

# Parcel 읽기 -> 같은 자리에 쓸 값 (0·null). 토큰은 생성 앱의 해석기가 그대로 실행한다.
#   i:N int, l:0 long, f:0 float, d:0 double, s string(null), b binder(null)
_READ_OPS: dict[str, list[str]] = {
    **{k: ["i:0"] for k in ("readInt", "readByte", "readBoolean", "readChar", "readShort")},
    "readLong": ["l:0"], "readFloat": ["f:0"], "readDouble": ["d:0"],
    **{k: ["s"] for k in ("readString", "readString8", "readString16", "readParcelable",
                          "readParcelableCreator", "readSerializable")},
    **{k: ["b"] for k in ("readStrongBinder", "readStrongInterface")},
    "readTypedObject": ["i:0"],
    # 길이 -1 = null 로 읽히는 것들
    **{k: ["i:-1"] for k in ("readBundle", "readPersistableBundle", "createStringArray", "readStringArray",
                             "createStringArrayList", "readStringList", "createTypedArray", "createTypedArrayList",
                             "readTypedList", "readTypedArray", "createIntArray", "createLongArray",
                             "createByteArray", "createBooleanArray", "createFloatArray", "createDoubleArray",
                             "createCharArray", "createBinderArray", "createBinderArrayList", "readArrayList",
                             "readList", "readParcelableArray", "readParcelableList", "readSparseArray",
                             "readHashMap", "readMap", "readValue", "readArray", "createInterfaceArrayList",
                             "readIntArray", "readLongArray", "readBinderList")},
}
# Parcel 을 인자로 받는 잘 알려진 읽기
_KNOWN_DELEGATES: dict[str, list[str]] = {
    "TextUtils.CHAR_SEQUENCE_CREATOR.createFromParcel": ["i:1", "s"],   # kind, string(null) -> null
}
# B·N·A 에서 후보 자리에 쓸 것
_TARGET_B = {"readParcelable": "par_rect", "readParcelableCreator": "par_rect",
             "readParcelableArray": "pararr_rect", "readParcelableList": "parlist_rect"}
_TARGET_N = {"readParcelable": "s", "readParcelableCreator": "s",
             "readParcelableArray": "i:-1", "readParcelableList": "i:-1"}

_FALSE_ON_ZERO = re.compile(r"(!=\s*0|>\s*0|==\s*1|>=\s*1)\s*\)?\s*$|^\s*\(?\s*\w+\.readBoolean\(\)\s*\)?\s*$|^\s*\(?\s*[\w.]+\.readBoolean\(\)")
_FLAG_COND = re.compile(r"^\(?\s*(!)?\s*([\w.]*Flags)\.(\w+)\(\)\s*\)?$")
_TRUE_ON_ZERO = re.compile(r"(==\s*0|<\s*1|<=\s*0)\s*\)?\s*$")


@dataclass
class Probe:
    id: str                     # p1, p2 ... (후보 id 는 candidate_id 에)
    candidate_id: str
    cve_id: str
    target_class: str           # Parcelable 단순 이름 (예: Widget)
    target_api: str
    expected_type: str          # 필드 선언 타입 (A 대조군용). 범용이면 ""
    expected_fqcn: str          # 그 타입의 전체 이름 (앱이 Class.forName 으로 씀)
    service: str                # ServiceManager 이름
    descriptor: str
    aidl_method: str
    code: int
    oneway: bool
    args_before: list[str]      # 대상 인자 앞의 인자 쓰기
    prefix: list[str]           # 대상 Parcelable 안, 후보 줄 앞까지
    target_b: str
    target_n: str
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class Skipped:
    candidate_id: str
    reason: str


# ---------------------------------------------------------------- Parcel 앞부분

def _node_text(src: bytes, n) -> str:
    return src[n.start_byte:n.end_byte].decode("utf-8", "replace")


def _invocations(node, src: bytes):
    """식 안의 method_invocation 을 실행 순서(인자 먼저, 왼쪽부터)로."""
    out = []

    def rec(n):
        if n.type in ("lambda_expression", "class_body"):
            return
        for c in n.children:
            rec(c)
        if n.type == "method_invocation":
            out.append(n)
    rec(node)
    return out


class _Walker:
    def __init__(self, methods, src: bytes, recv: str, target_line: int, target_api: str):
        self.methods = methods
        self.src = src
        self.recv = recv
        self.target_line = target_line
        self.target_api = target_api
        self.ops: list[str] = []
        self.warnings: list[str] = []
        self.found = False
        self.depth = 0

    # -- 식 하나 --
    def expr(self, node, recv: str) -> None:
        for inv in _invocations(node, self.src):
            if self.found:
                return
            name_n = inv.child_by_field_name("name")
            obj_n = inv.child_by_field_name("object")
            args_n = inv.child_by_field_name("arguments")
            name = _node_text(self.src, name_n) if name_n else ""
            obj = _node_text(self.src, obj_n) if obj_n else ""
            line = inv.start_point[0] + 1
            if obj == recv:
                if name in TARGET_APIS and name == self.target_api and line == self.target_line:
                    self.found = True
                    return
                ops = _READ_OPS.get(name)
                if ops is None:
                    self.warnings.append(f"모르는 Parcel 읽기 {name} (i:0 으로 가정)")
                    ops = ["i:0"]
                self.ops += ops
                continue
            args = [_node_text(self.src, a) for a in (args_n.named_children if args_n else [])]
            if recv in args:
                full = f"{obj}.{name}" if obj else name
                if full in _KNOWN_DELEGATES:
                    self.ops += _KNOWN_DELEGATES[full]
                    continue
                if (not obj or obj == "this" or obj[:1].islower()) and self.depth < 3 and self.delegate(name, args.index(recv)):
                    continue
                if name.endswith("createFromParcel") or name.startswith("read"):
                    self.ops.append("i:0")
                    self.warnings.append(f"Parcel 을 넘기는 호출 {full}(..) 내부를 모름 (i:0 으로 가정)")
                else:
                    self.warnings.append(f"Parcel 을 넘기는 호출 {full}(..) 내부를 모름 (건너뜀)")

    def delegate(self, name: str, pos: int) -> bool:
        cands = [m for m in self.methods if m.name == name and len(m.params) > pos
                 and m.params[pos][0].split(".")[-1] == "Parcel"]
        if not cands:
            return False
        m = cands[0]
        pname = m.params[pos][1]
        body = m.node.child_by_field_name("body")
        if body is None:
            return False
        self.depth += 1
        self.block(body, pname)
        self.depth -= 1
        return True

    def fqcn(self, cls: str) -> str:
        if "." in cls and cls[0].islower():
            return cls
        text = self.src.decode("utf-8", "replace")
        m = re.search(rf"^\s*import\s+([\w.]+\.{re.escape(cls)})\s*;", text, re.M)
        if m:
            return m.group(1)
        pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
        return f"{pkg.group(1)}.{cls}" if pkg else cls

    # -- 문장 --
    def block(self, node, recv: str) -> None:
        for st in node.named_children:
            if self.found:
                return
            self.stmt(st, recv)

    def _contains_target(self, node) -> bool:
        return node is not None and node.start_point[0] + 1 <= self.target_line <= node.end_point[0] + 1

    def stmt(self, st, recv: str) -> None:
        t = st.type
        if t in ("block", "constructor_body"):
            self.block(st, recv)
        elif t == "if_statement":
            cond = st.child_by_field_name("condition")
            cons = st.child_by_field_name("consequence")
            alt = st.child_by_field_name("alternative")
            before = len(self.ops)
            self.expr(cond, recv)
            if self.found:
                return
            reads_in_cond = len(self.ops) > before
            ctext = _node_text(self.src, cond).strip()
            if self._contains_target(cons):
                if reads_in_cond and not _TRUE_ON_ZERO.search(ctext):
                    if _FALSE_ON_ZERO.search(ctext) and len(self.ops) - before == 1:
                        self.ops[-1] = "i:1"        # 조건을 참으로 (예: readByte() == 1)
                    else:
                        self.warnings.append(f"후보가 조건 '{ctext}' 안쪽: 조건을 참으로 만드는 값 필요 (확인 필요)")
                self.stmt(cons, recv)
            elif self._contains_target(alt):
                self.stmt(alt, recv)
            elif reads_in_cond and _TRUE_ON_ZERO.search(ctext):
                self.stmt(cons, recv)
            elif reads_in_cond and _FALSE_ON_ZERO.search(ctext):
                if alt is not None:
                    self.stmt(alt, recv)
            else:
                flag = _FLAG_COND.match(ctext) if not reads_in_cond else None
                if flag and alt is None:
                    # 기능 플래그 분기: 앱이 기기에서 플래그 값을 읽어 그대로 따라간다
                    neg, fcls, fmeth = flag.groups()
                    self.ops.append(f"{'ifnot' if neg else 'if'}:{self.fqcn(fcls)}#{fmeth}")
                    self.stmt(cons, recv)
                    self.ops.append("endif")
                elif not reads_in_cond:
                    self.warnings.append(f"앞선 값에 따른 분기 '{ctext}' (참 쪽을 따라감, 확인 필요)")
                    self.stmt(cons, recv)
                else:
                    self.warnings.append(f"조건 '{ctext}' 을 0 으로 평가 못 함 (거짓 쪽 가정)")
                    if alt is not None:
                        self.stmt(alt, recv)
        elif t in ("for_statement", "while_statement", "do_statement", "enhanced_for_statement"):
            body = st.child_by_field_name("body")
            for fld in ("init", "condition", "value"):
                n = st.child_by_field_name(fld)
                if n is not None:
                    self.expr(n, recv)
            if self._contains_target(body):
                self.warnings.append("후보가 반복문 안: 한 번 도는 값 필요 (확인 필요)")
                self.stmt(body, recv)
        elif t == "switch_expression" or t == "switch_statement":
            self.warnings.append("switch 분기 (내용 건너뜀, 확인 필요)")
        elif t == "try_statement":
            for c in st.named_children:
                if c.type == "block":
                    self.stmt(c, recv)
                    break
        elif t == "return_statement" and not self._contains_target(st):
            self.expr(st, recv)
        else:
            self.expr(st, recv)


def parcel_prefix(file: Path, cls: str, method_sig: str, line: int, api: str, rel: str = ""):
    """후보 줄 앞까지 Parcel 에 쓸 토큰. (ops, warnings, recv, method) 또는 오류 문자열."""
    methods = parse_methods(file, rel)
    m = next((x for x in methods if x.start_line <= line <= x.end_line
              and (not cls or x.cls.endswith(cls.split(".")[-1]) or cls.endswith(x.simple_cls))), None)
    if m is None:
        m = next((x for x in methods if x.start_line <= line <= x.end_line), None)
    if m is None:
        return f"후보 줄을 품은 메서드를 못 찾음 ({method_sig})"
    entry = _entry_method(methods, m)
    pidx = next((i for i, (t, _) in enumerate(entry.params) if t.split(".")[-1] == "Parcel"), None)
    if pidx is None:
        return f"{entry.signature} 에 Parcel 인자가 없음"
    recv = entry.params[pidx][1]
    w = _Walker(methods, m.source, recv, line, api)
    body = entry.node.child_by_field_name("body")
    w.block(body, recv)
    if not w.found:
        return f"{entry.signature} 에서 후보 호출까지 못 감"
    if entry is not m:
        w.warnings.insert(0, f"시작점 {entry.signature} (후보 메서드 {m.signature} 를 거쳐 감)")
    elif not _is_entry(m):
        w.warnings.insert(0, f"Parcel 시작점(생성자·createFromParcel)을 못 찾아 {m.signature} 부터 계산 (앞부분 불확실)")
    return w.ops, w.warnings, recv, m


_ENTRY_NAMES = ("createFromParcel", "readFromParcel")


def _is_entry(m) -> bool:
    has_parcel = any(t.split(".")[-1] == "Parcel" for t, _ in m.params)
    return has_parcel and (m.name in _ENTRY_NAMES or m.return_type == "")


def _entry_method(methods, m, depth: int = 0):
    """후보 메서드가 Parcel 시작점(생성자·createFromParcel·readFromParcel)이 아니면, 같은 파일에서
    Parcel 을 넘겨 부르는 쪽으로 올라간다 (최대 3단계)."""
    if _is_entry(m) or depth >= 3:
        return m
    callers = [x for x in methods if x is not m and any(
        c.name == m.name and any(t.split(".")[-1] == "Parcel" for t, _ in x.params) for c in x.calls())]
    callers.sort(key=lambda x: (not _is_entry(x), x.start_line))
    return _entry_method(methods, callers[0], depth + 1) if callers else m


# ---------------------------------------------------------------- 필드 타입 (A 대조군)

def fqcn_in_file(file: Path, simple: str) -> str:
    """파일의 import·package 로 단순 이름 -> 전체 이름. 못 찾으면 ""."""
    if not simple:
        return ""
    text = Path(file).read_text(encoding="utf-8", errors="replace")
    m = re.search(rf"^\s*import\s+([\w.]+\.{re.escape(simple)})\s*;", text, re.M)
    if m:
        return m.group(1)
    if re.search(rf"\b(class|interface)\s+{re.escape(simple)}\b", text):
        pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
        return f"{pkg.group(1)}.{simple}" if pkg else simple
    pkg = re.search(r"^\s*package\s+([\w.]+)\s*;", text, re.M)
    return f"{pkg.group(1)}.{simple}" if pkg else ""


def expected_type(file: Path, line: int) -> str:
    lines = Path(file).read_text(encoding="utf-8", errors="replace").splitlines()
    text = lines[line - 1] if 0 < line <= len(lines) else ""
    m = re.search(r"\(\s*([A-Z][\w.]*)\s*(?:\[\])?\s*\)\s*\w+\.readParcelable", text)
    if m:
        return m.group(1).split(".")[-1]
    m = re.search(r"([\w.]+)\s*=\s*(?:\([^)]*\)\s*)?\w+\.readParcelable", text)
    if not m:
        return ""
    fld = m.group(1).split(".")[-1]
    src = "\n".join(lines)
    d = re.search(rf"\b([A-Z][\w.]*(?:<[^;=]*?>)?)(\[\])?\s+{re.escape(fld)}\s*[;=]", src)
    if not d:
        return ""
    t = re.sub(r"<.*>", "", d.group(1)).split(".")[-1]
    return "" if t in ("Parcelable", "Object", "T") else t


# ---------------------------------------------------------------- AIDL 인자

def aidl_arg_ops(method: AidlMethod, upto: int, interfaces_names: set[str]) -> tuple[list[str], list[str]]:
    ops, warns = [], []
    for p in method.params[:upto]:
        t = re.sub(r"<.*>", "", p.type).strip()
        simple = t.split(".")[-1]
        if p.direction == "out":
            if p.is_array:
                ops.append("i:-1")
            continue
        if p.is_array or simple in ("List", "Map"):
            ops.append("i:-1")
        elif simple in ("int", "byte", "char", "short", "boolean"):
            ops.append("i:0")
        elif simple == "long":
            ops.append("l:0")
        elif simple == "float":
            ops.append("f:0")
        elif simple == "double":
            ops.append("d:0")
        elif simple == "String":
            ops.append("s")
        elif simple == "IBinder" or simple in interfaces_names:
            ops.append("b")
        elif simple == "CharSequence":
            ops.append("i:0")
        else:
            ops.append("i:0")   # Parcelable null (typed object)
    return ops, warns


# ---------------------------------------------------------------- 서비스 이름

_CTX_CONST = re.compile(r'public\s+static\s+final\s+String\s+(\w+)\s*=\s*"([^"]+)"\s*;')


def context_constants(root: Path) -> dict[str, str]:
    p = Path(root) / "core/java/android/content/Context.java"
    if not p.is_file():
        return {}
    return dict(_CTX_CONST.findall(p.read_text(encoding="utf-8", errors="replace")))


def service_names(root: Path, iface_names: set[str], extra_dirs: list[str] | None = None) -> dict[str, str]:
    """I<Name>.Stub.asInterface( 근처의 Context.X / "문자열" 로 서비스 이름 추정. 가장 많이 나온 것."""
    root = Path(root)
    consts = context_constants(root)
    counts: dict[str, dict[str, int]] = {n: {} for n in iface_names}
    pat = re.compile(r"\b(" + "|".join(map(re.escape, sorted(iface_names))) + r")\.Stub\.asInterface\(") if iface_names else None
    if pat is None:
        return {}
    dirs = extra_dirs or ["core/java", "apex", "services", "packages", "media/java", "telephony", "wifi", "location"]
    for d in dirs:
        base = root / d
        if not base.exists():
            continue
        for f in base.rglob("*.java"):
            try:
                txt = f.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if ".Stub.asInterface(" not in txt:
                continue
            lines = txt.splitlines()
            for i, ln in enumerate(lines):
                for mm in pat.finditer(ln):
                    win = "\n".join(lines[max(0, i - 6): i + 3])
                    names = [consts.get(c) for c in re.findall(r"Context\.([A-Z_][A-Z0-9_]*)", win)]
                    names += re.findall(r'(?:get|wait|check)\w*Service\w*\(\s*"([^"]+)"', win)
                    for cls_, const in re.findall(r'(?:get|wait|check)\w*Service\w*\(\s*(?:([A-Z]\w*)\.)?([A-Z][A-Z0-9_]+)\s*\)', win):
                        if cls_ == "Context":
                            continue
                        names.append(_resolve_const(root, cls_ or f.stem, const, f if not cls_ else None))
                    for n in names:
                        if n:
                            w = 3 if ("SystemServiceRegistry" in f.name or "FrameworkInitializer" in f.name) else 1
                            counts[mm.group(1)][n] = counts[mm.group(1)].get(n, 0) + w
    return {k: max(v, key=v.get) for k, v in counts.items() if v}


_CLASS_INDEX: dict[str, dict[str, Path]] = {}


def _resolve_const(root: Path, cls: str, const: str, same_file: Path | None) -> str:
    """Cls.CONST 의 문자열 값 (같은 저장소 안의 Cls.java 에서)."""
    paths = [same_file] if same_file else []
    if not paths:
        key = str(root)
        if key not in _CLASS_INDEX:
            idx: dict[str, Path] = {}
            for d in ("core/java", "services", "apex", "packages", "media/java", "telephony", "wifi", "location"):
                b = root / d
                if b.exists():
                    for f in b.rglob("*.java"):
                        idx.setdefault(f.stem, f)
            _CLASS_INDEX[key] = idx
        p = _CLASS_INDEX[key].get(cls)
        paths = [p] if p else []
    for p in paths:
        try:
            m = re.search(rf'\b{re.escape(const)}\s*=\s*"([^"]+)"', p.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if m:
            return m.group(1)
    return ""


# ---------------------------------------------------------------- 계획

def build_plan(candidates: list[dict], root: Path, service_overrides: dict[str, str] | None = None,
               aidl_dirs: list[str] | None = None, max_methods: int = 1):
    root = Path(root)
    targets = [c for c in candidates if c.get("api") in TARGET_APIS]
    skipped = [Skipped(c.get("id", ""), "대상 아님 (Parcelable 타입 없는 읽기만 지원)")
               for c in candidates if c.get("api") not in TARGET_APIS]
    interfaces = load_interfaces(root, aidl_dirs)
    iface_names = {it.name for it in interfaces}
    probes: list[Probe] = []
    need: list[tuple[dict, list, list, str, list[tuple[AidlInterface, AidlMethod, int]]]] = []
    for c in targets:
        f = root / c["file"]
        if not f.is_file():
            skipped.append(Skipped(c["id"], "소스 파일 없음"))
            continue
        res = parcel_prefix(f, c.get("cls", ""), c.get("method", ""), int(c["line"]), c["api"], c["file"])
        if isinstance(res, str):
            skipped.append(Skipped(c["id"], res))
            continue
        ops, warns, _recv, m = res
        tcls = m.simple_cls if hasattr(m, "simple_cls") else m.cls.split(".")[-1]
        if m.name == "createFromParcel":
            # 익명 CREATOR 안이면 바깥 클래스가 대상
            tcls = m.cls.split(".")[0].split("$")[0] if "." not in m.cls else m.cls.split(".")[-2]
        hits = methods_taking(interfaces, tcls)
        if not hits:
            skipped.append(Skipped(c["id"], f"{tcls} 를 인자로 직접 받는 AIDL 메서드 없음 (중첩 전달은 미지원)"))
            continue
        need.append((c, ops, warns, tcls, hits))
    svc = service_names(root, {h[0].name for *_x, hs in need for h in hs})
    svc.update(service_overrides or {})
    n = 0
    for c, ops, warns, tcls, hits in need:
        # 서비스 이름을 아는 인터페이스(=system_server 가 받는 쪽) 우선, 그다음 oneway 아닌 것, 인자 적은 것
        hits = sorted(hits, key=lambda h: (h[0].name not in svc, h[1].oneway, len(h[1].params), h[1].code))
        for it, am, pos in hits[:max_methods]:
            name = svc.get(it.name, "")
            w = list(warns)
            if not name:
                w.append(f"{it.name} 서비스 이름을 못 찾음 (--service {it.name}=이름 으로 지정)")
            args, aw = aidl_arg_ops(am, pos, iface_names)
            etype = expected_type(root / c["file"], int(c["line"]))
            n += 1
            probes.append(Probe(
                id=f"p{n}", candidate_id=c["id"], cve_id=c.get("cve_id", ""), target_class=tcls,
                target_api=c["api"], expected_type=etype, expected_fqcn=fqcn_in_file(root / c["file"], etype),
                service=name, descriptor=it.descriptor, aidl_method=am.name, code=am.code, oneway=am.oneway,
                args_before=args, prefix=ops, target_b=_TARGET_B[c["api"]], target_n=_TARGET_N[c["api"]],
                warnings=w + aw))
    return probes, skipped
