"""AIDL 인터페이스 파서 (M8 동적 확인용, 최소 기능).

트랜잭션 코드, 인자 순서·방향·타입, oneway 여부만 뽑는다. 생성 스텁이 onTransact 에서
인자를 읽는 순서를 그대로 재현하기 위한 것이라, 그 밖의 문법(상수 값, 어노테이션 인자 등)은 버린다.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

FIRST_CALL_TRANSACTION = 1

_COMMENT = re.compile(r"//[^\n]*|/\*.*?\*/", re.S)
_ANNOT = re.compile(r"@\w+(?:\.\w+)*(?:\s*\((?:[^()]|\([^()]*\))*\))?")
_PACKAGE = re.compile(r"^\s*package\s+([\w.]+)\s*;", re.M)
_IFACE = re.compile(r"\b(oneway\s+)?interface\s+(\w+)\s*\{")
_METHOD = re.compile(r"^(oneway\s+)?([\w.<>\[\], ]+?)\s+(\w+)\s*\((.*)\)\s*(?:=\s*(\d+))?$", re.S)

PRIMITIVES = {"int", "long", "boolean", "byte", "char", "short", "float", "double", "void"}


@dataclass
class AidlParam:
    direction: str      # in | out | inout
    type: str           # 공백 정리한 원래 타입 (예: List<String>, AlarmManager.AlarmClockInfo)
    name: str

    @property
    def simple(self) -> str:
        """제네릭·배열을 뺀 마지막 이름 (AlarmManager.AlarmClockInfo -> AlarmClockInfo)."""
        t = re.sub(r"<.*>", "", self.type).replace("[]", "").strip()
        return t.rsplit(".", 1)[-1]

    @property
    def is_array(self) -> bool:
        return self.type.endswith("[]")


@dataclass
class AidlMethod:
    name: str
    return_type: str
    params: list[AidlParam]
    code: int
    oneway: bool


@dataclass
class AidlInterface:
    package: str
    name: str
    file: str
    oneway: bool
    methods: list[AidlMethod] = field(default_factory=list)

    @property
    def descriptor(self) -> str:
        return f"{self.package}.{self.name}" if self.package else self.name


def _split_top(s: str, sep: str) -> list[str]:
    out, depth, cur = [], 0, []
    for ch in s:
        if ch in "(<{[":
            depth += 1
        elif ch in ")>}]":
            depth -= 1
        if ch == sep and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if "".join(cur).strip():
        out.append("".join(cur))
    return out


def _body(text: str, open_idx: int) -> str:
    depth = 0
    for i in range(open_idx, len(text)):
        if text[i] == "{":
            depth += 1
        elif text[i] == "}":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1:i]
    return text[open_idx + 1:]


def _param(raw: str) -> AidlParam | None:
    s = " ".join(_ANNOT.sub(" ", raw).split())
    if not s:
        return None
    direction = "in"
    m = re.match(r"^(in|out|inout)\s+(.*)$", s)
    if m:
        direction, s = m.group(1), m.group(2)
    s = re.sub(r"\s*([<>,\[\]])\s*", r"\1", s).replace(",", ", ")
    parts = s.rsplit(" ", 1)
    if len(parts) != 2:
        return None
    return AidlParam(direction, parts[0].strip(), parts[1].strip())


def parse_aidl(text: str, file: str = "") -> AidlInterface | None:
    """AIDL 문자열 하나를 파싱. interface 가 없으면 (parcelable 선언 등) None."""
    clean = _COMMENT.sub(" ", text)
    m = _IFACE.search(clean)
    if not m:
        return None
    pkg = _PACKAGE.search(clean)
    iface = AidlInterface(pkg.group(1) if pkg else "", m.group(2), file, bool(m.group(1)))
    body = _body(clean, m.end() - 1)
    # 안쪽 블록(중첩 parcelable·enum 등)은 통째로 버린다
    body = re.sub(r"\b(parcelable|enum|union|interface)\s+\w+\s*\{[^{}]*\}", " ", body)
    index = 0
    for stmt in _split_top(body, ";"):
        s = " ".join(_ANNOT.sub(" ", stmt).split())
        if not s or s.startswith("const ") or "(" not in s:
            continue
        mm = _METHOD.match(s)
        if not mm:
            continue
        oneway_kw, ret, name, params_s, code_s = mm.groups()
        params = [p for p in (_param(x) for x in _split_top(params_s, ",")) if p]
        if code_s is not None:
            code = FIRST_CALL_TRANSACTION + int(code_s)
        else:
            code = FIRST_CALL_TRANSACTION + index
        iface.methods.append(AidlMethod(name, ret.strip(), params, code, bool(oneway_kw) or iface.oneway))
        index += 1
    return iface


def load_interfaces(root: Path, rel_dirs: list[str] | None = None) -> list[AidlInterface]:
    """root 아래 *.aidl 을 모두 읽는다 (rel_dirs 가 있으면 그 아래만)."""
    root = Path(root)
    bases = [root / d for d in rel_dirs] if rel_dirs else [root]
    out: list[AidlInterface] = []
    seen: set[Path] = set()
    for b in bases:
        if not b.exists():
            continue
        for p in sorted(b.rglob("*.aidl")):
            if p in seen:
                continue
            seen.add(p)
            try:
                it = parse_aidl(p.read_text(encoding="utf-8", errors="replace"), str(p.relative_to(root)))
            except Exception:  # noqa: BLE001 - 깨진 파일은 건너뜀
                continue
            if it and it.methods:
                out.append(it)
    return out


def methods_taking(interfaces: list[AidlInterface], simple_type: str) -> list[tuple[AidlInterface, AidlMethod, int]]:
    """simple_type 을 'in' 인자로 직접 받는 메서드 (인터페이스, 메서드, 인자 위치)."""
    hits = []
    for it in interfaces:
        for m in it.methods:
            for i, p in enumerate(m.params):
                if p.direction != "out" and not p.is_array and p.simple == simple_type and "<" not in p.type:
                    hits.append((it, m, i))
                    break
    return hits
