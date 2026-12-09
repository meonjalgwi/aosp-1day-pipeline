"""후보 라벨링(tp/fp/hold)용 근거 코드를 한 파일로 뽑는다.

후보마다 아래를 적는다 (docs/limitations.md 라벨 판정 기준표 ①②③ 확인용).
- 후보 메서드 전체 코드와 수식어·어노테이션 (@EnforcePermission, @RequiresPermission 등)
- 감싸는 클래스 선언 (extends I*.Stub 이면 Binder 진입점)
- 이 메서드를 부르는 곳(git grep, 테스트 제외)과 그 호출 메서드 안의 권한 검사 여부

사용:
    python scripts/dump_candidate_context.py --aosp-root aosp/frameworks/base \
        --candidates examples/output/candidates.json --out output/candidate_context.md
"""
from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aosp1day.analysis.java_ast import parse_methods  # noqa: E402

GUARD_RE = re.compile(
    r"(enforce\w*Permission\w*|check\w*Permission\w*|@EnforcePermission|@RequiresPermission"
    r"|@PermissionManuallyEnforced|enforceCallingOrSelf\w*|isCallerSystem\w*|enforceSystem\w*"
    r"|Binder\.getCallingUid|checkCaller\w*|enforce\w*Caller\w*)")
MAX_METHOD_LINES = 120
MAX_CALLERS = 15


def class_headers(method) -> list[str]:
    out = []
    n = method.node.parent
    src = method.source
    while n is not None:
        if n.type in ("class_declaration", "interface_declaration", "enum_declaration", "record_declaration"):
            body = n.child_by_field_name("body")
            end = body.start_byte if body else n.end_byte
            head = src[n.start_byte:end].decode("utf-8", "replace")
            head = re.sub(r"/\*\*.*?\*/", "", head, flags=re.S)
            out.append(" ".join(head.split()))
        elif n.type == "object_creation_expression":
            t = n.child_by_field_name("type")
            out.append("new " + src[t.start_byte:t.end_byte].decode() + "() { ... }  (익명 클래스)")
        n = n.parent
    return out


def method_at(methods, line):
    hits = [m for m in methods if m.node.start_point[0] + 1 <= line <= m.end_line]
    return min(hits, key=lambda m: m.end_line - m.start_line) if hits else None


_cache: dict[str, list] = {}


def methods_of(root: Path, rel: str):
    if rel not in _cache:
        try:
            _cache[rel] = parse_methods(root / rel, rel)
        except Exception:  # noqa: BLE001
            _cache[rel] = []
    return _cache[rel]


def callers(root: Path, name: str, self_file: str, self_line: int):
    if name in ("<init>",) or not name:
        return []
    r = subprocess.run(["git", "-C", str(root), "grep", "-n", "-I", "-E", rf"\b{re.escape(name)}\s*\(",
                        "--", "*.java", ":!*/tests/*", ":!*/test/*", ":!*Test*.java"],
                       capture_output=True, text=True, encoding="utf-8", errors="replace")
    out = []
    for row in r.stdout.splitlines():
        try:
            rel, ln, text = row.split(":", 2)
            ln = int(ln)
        except ValueError:
            continue
        if re.search(rf"\b(void|boolean|int|long|[A-Z]\w*(<.*>)?)\s+{re.escape(name)}\s*\(", text) and "=" not in text \
                and "return" not in text:
            continue  # 선언 줄
        m = method_at(methods_of(root, rel), ln)
        if m is None:
            continue
        if rel == self_file and m.node.start_point[0] + 1 <= self_line <= m.end_line:
            continue
        modtxt = ""
        for c in m.node.children:
            if c.type == "modifiers":
                modtxt = " ".join(c.text.decode("utf-8", "replace").split())
        guards = sorted(set(g for g in GUARD_RE.findall(m.text)))
        heads = class_headers(m)
        stub = any(re.search(r"extends\s+[\w.]*I\w+\.Stub\b", h) for h in heads)
        out.append(dict(file=rel, line=ln, caller=f"{m.cls}.{m.signature}", modifiers=modtxt,
                        guards=guards, binder_stub=stub, text=text.strip()[:160]))
        if len(out) >= MAX_CALLERS:
            break
    return out


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--aosp-root", default="aosp/frameworks/base")
    ap.add_argument("--candidates", default="examples/output/candidates.json")
    ap.add_argument("--out", default="output/candidate_context.md")
    a = ap.parse_args()
    root = Path(a.aosp_root)
    data = json.loads(Path(a.candidates).read_text(encoding="utf-8"))
    lines = [f"# 후보 근거 코드 ({data.get('aosp_revision', '')[:12]})", ""]
    for i, c in enumerate(data["candidates"], 1):
        ms = methods_of(root, c["file"])
        m = method_at(ms, c["line"])
        lines += [f"## [{i}] {c['cve_id']} | {c['cls']}.{c['method']} | {c['file']}:{c['line']}",
                  f"- api: `{c['api']}` receiver: `{c.get('receiver')}` reason: {c.get('reason')}", ""]
        if m is None:
            lines += ["(메서드를 찾지 못함)", ""]
            continue
        for h in reversed(class_headers(m)):
            lines.append(f"- class: `{h}`")
        body = m.text.splitlines()
        if len(body) > MAX_METHOD_LINES:
            body = body[:MAX_METHOD_LINES] + [f"... ({len(body) - MAX_METHOD_LINES}줄 생략)"]
        lines += ["", "```java", *body, "```", ""]
        cs = callers(root, m.name, c["file"], c["line"])
        lines.append(f"호출하는 곳 {len(cs)}개 (최대 {MAX_CALLERS}):")
        for x in cs:
            flag = " [Stub]" if x["binder_stub"] else ""
            g = ", ".join(x["guards"]) if x["guards"] else "-"
            lines.append(f"- {x['file']}:{x['line']} `{x['caller']}`{flag} 수식어=`{x['modifiers']}` 검사={g}")
            lines.append(f"  - `{x['text']}`")
        lines.append("")
    out = Path(a.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text("\n".join(lines), encoding="utf-8")
    print(f"[context] 후보 {len(data['candidates'])}개 -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
