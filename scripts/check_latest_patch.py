"""최신 Android(스캔 대상 revision)에 CVE 패치가 들어가 있는지 CVE 단위로 판정한다.

12/7 중간 발표 피드백 "대시보드의 CVE 가 최신 Android 17(스캔 대상)에서 패치됐는지 반영" (#80).
LLM 은 쓰지 않는다. 파일 내용과 java_ast 파싱 결과만 본다.

입력 (CVE 마다)
    patterns/<CVE>.json                 패치가 바꾼 메서드(analysis.changes)와 추가한 코드(vuln_pattern)
    sources/<CVE>/source.json           change_id
    examples/output/<CVE>/candidates.json  원래 수정 메서드에 걸린 후보 수
    aosp/frameworks/base                스캔 대상 소스 (verify_aosp_snapshot 으로 revision 확인, 다르면 중단)

판정 (A·B·C)
    A 메서드 있음 : analysis.changes 의 .java 메서드(deleted 제외)를 모두 같은 파일에서 찾음
    B 추가 코드 있음 : 원래 메서드 안, 또는 그 메서드가 직접 부르는 같은 파일의 메서드(1단계) 안에서 찾음
        GUARD_ADDITION        guard.locations[].api 호출
        PRECONDITION_ADDITION precondition[].text 조건식 (주석·공백 정규화 후 포함 여부)
        API_REPLACEMENT       safe_api[].name 호출 + 인자 수(argc)
        항목이 여러 개면 모두 있어야 통과
    C 원래 수정 메서드 후보 0건 : candidates.json 에서 같은 파일·같은 메서드 이름에 걸린 후보 수가 0
        candidates.json 이 없거나 그 aosp_revision 이 확인하는 revision 과 다르면 C 를 판단할 수 없음 → 확인 불가
    → A·B·C 모두: 반영됨 / A 있고 B 없음: 미반영 의심 / A 없음: 확인 불가 / B 있는데 C 아님: 불일치

Android 17 파일 읽기
    작업 트리에 있으면 source = "worktree", 없으면 git -C <aosp> show <revision>:<path> 로 읽고 source = "git_object".
    git 객체에도 없으면 그 메서드는 확인 불가.

결과
    examples/output/<CVE>/latest_check.json
    미반영 의심이면 위치·줄 번호·원문을 적지 않고 verdict 만 남긴다 (docs/limitations.md L5).

사용 (리포 루트에서):
    python scripts/check_latest_patch.py                         # examples/output 의 대표 CVE 전부
    python scripts/check_latest_patch.py --cve CVE-2023-40111    # 하나만
    python scripts/check_latest_patch.py --aosp-root aosp/frameworks/base --revision 008444ab
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from aosp1day.analysis import java_ast  # noqa: E402
from aosp1day.snapshot import SnapshotError, verify_aosp_snapshot  # noqa: E402

GENERATED_BY = "scripts/check_latest_patch.py"
DEFAULT_REVISION = "008444ab4b0b846a884dcbe6de97d8d5cd4e7451"   # config.example.yaml scan.aosp_revision
DEFAULT_AOSP = "aosp/frameworks/base"

PATCHED = "반영됨"
SUSPECT = "미반영 의심"
UNKNOWN = "확인 불가"
MISMATCH = "불일치"

L5_NOTE = "미반영 의심이라 위치·줄 번호·원문을 적지 않음 (docs/limitations.md L5)"


# --------------------------------------------------------------------------- Android 17 파일 읽기


def read_latest(aosp_root: Path, revision: str, rel: str) -> tuple[bytes | None, str]:
    """(파일 바이트, source). 작업 트리 → git 객체 순서. 둘 다 없으면 (None, "missing")."""
    path = aosp_root / rel
    if path.is_file():
        return path.read_bytes(), "worktree"
    out = subprocess.run(["git", "-C", str(aosp_root), "show", f"{revision}:{rel}"], capture_output=True)
    if out.returncode == 0:
        return out.stdout, "git_object"
    return None, "missing"


# --------------------------------------------------------------------------- 메서드 찾기


def _simple(cls: str) -> str:
    named = [p for p in cls.split(".") if p and not p.startswith("new ") and "#" not in p]
    return named[-1] if named else ""


def find_method(methods: list[java_ast.Method], cls: str, signature: str) -> java_ast.Method | None:
    """class 경로 + signature → 가장 안쪽 클래스 이름 + signature → (하나뿐이면) signature."""
    same_sig = [m for m in methods if m.signature == signature]
    for pick in (
        [m for m in same_sig if m.cls == cls],
        [m for m in same_sig if cls and _simple(m.cls) == _simple(cls)],
        same_sig if len(same_sig) == 1 else [],
    ):
        if pick:
            return pick[0]
    return None


def callees(method: java_ast.Method, methods: list[java_ast.Method]) -> list[java_ast.Method]:
    """method 가 직접 부르는 같은 파일의 메서드 (이름 + 인자 수가 맞는 것, 자기 자신 제외)."""
    out: list[java_ast.Method] = []
    for call in method.calls():
        for m in methods:
            if m is method or m in out:
                continue
            if m.name == call.name and len(m.params) == len(call.args):
                out.append(m)
    return out


# --------------------------------------------------------------------------- 추가 코드 찾기


def added_items(pattern: dict) -> tuple[str, list[dict]]:
    """(pattern_type, [{kind, file, method, expected, api, text, argc}])."""
    vp = pattern.get("vuln_pattern", {}) or {}
    ptype = vp.get("pattern_type", "")
    items: list[dict] = []
    if ptype == "GUARD_ADDITION":
        for loc in (vp.get("guard") or {}).get("locations", []) or []:
            items.append({"kind": "guard", "file": loc.get("file", ""), "method": loc.get("method", ""),
                          "expected": loc.get("api", ""), "api": loc.get("api", ""),
                          "snippet": loc.get("snippet", "")})
    elif ptype == "PRECONDITION_ADDITION":
        for p in vp.get("precondition", []) or []:
            items.append({"kind": "precondition", "file": p.get("file", ""), "method": p.get("method", ""),
                          "expected": p.get("text", ""), "text": p.get("text", "")})
    elif ptype == "API_REPLACEMENT":
        for s in vp.get("safe_api", []) or []:
            items.append({"kind": "safe_api", "file": s.get("file", ""), "method": s.get("method", ""),
                          "expected": f"{s.get('name', '')} (argc {s.get('argc')})",
                          "api": s.get("name", ""), "argc": s.get("argc"), "snippet": s.get("snippet", "")})
    return ptype, items


def match_in(method: java_ast.Method, item: dict) -> tuple[int, str] | None:
    """method 안에서 item 을 찾으면 (줄, 원문)."""
    if item["kind"] == "precondition":
        want = java_ast.normalize(item["text"])
        for c in method.conditions():
            if want and want in java_ast.normalize(c.text):
                return c.line, c.text
        return None
    hits = [call for call in method.calls() if call.name == item["api"]
            and not (item["kind"] == "safe_api" and item.get("argc") is not None and len(call.args) != item["argc"])]
    # 판정은 이름(+argc) 기준. 같은 이름 호출이 여럿이면 패치 snippet 과 같은 호출을 먼저 보여 준다
    want = java_ast.normalize(item.get("snippet", ""))
    hits.sort(key=lambda call: not (want and want in java_ast.normalize(call.text)))
    return (hits[0].line, hits[0].text) if hits else None


def search(method: java_ast.Method, methods: list[java_ast.Method], item: dict) -> dict:
    hit = match_in(method, item)
    if hit:
        return {"found": hit[1], "line": hit[0], "checked_in": "same_method", "delegate": None}
    for callee in callees(method, methods):
        hit = match_in(callee, item)
        if hit:
            return {"found": hit[1], "line": hit[0], "checked_in": "delegate_1hop",
                    "delegate": f"{callee.cls}.{callee.signature}"}
    return {"found": None, "line": None, "checked_in": None, "delegate": None}


# --------------------------------------------------------------------------- CVE 하나 판정


def decide(a: bool, b: bool, c: bool) -> str:
    if not a:
        return UNKNOWN
    if b and c:
        return PATCHED
    if not b:
        return SUSPECT      # C 가 아니어도(원래 위치 후보 있음) B 와 같은 방향이라 엇갈리지 않음
    return MISMATCH         # B 는 있는데 원래 위치에 후보가 남음


def check_cve(cve: str, root: Path, aosp_root: Path, revision: str) -> dict:
    pattern = json.loads((root / "patterns" / f"{cve}.json").read_text(encoding="utf-8"))
    src_path = root / "sources" / cve / "source.json"
    source = json.loads(src_path.read_text(encoding="utf-8")) if src_path.is_file() else {}
    cand_path = root / "examples" / "output" / cve / "candidates.json"
    cands = json.loads(cand_path.read_text(encoding="utf-8")) if cand_path.is_file() else None

    notes: list[str] = []
    changed_files = (pattern.get("patch", {}) or {}).get("changed_files", []) or []
    non_java = [f for f in changed_files if not f.endswith(".java")]
    if non_java:
        notes.append("판정에서 뺀 .java 가 아닌 파일: " + ", ".join(non_java))
    changes = [c for c in (pattern.get("analysis", {}) or {}).get("changes", []) or []
               if str(c.get("file", "")).endswith(".java")]
    deleted = [c for c in changes if c.get("status") == "deleted"]
    if deleted:
        notes.append("deleted 메서드는 A 에서 뺌: " + ", ".join(f"{c['file']}:{c.get('signature')}" for c in deleted))
    changes = [c for c in changes if c.get("status") != "deleted"]

    ptype, items = added_items(pattern)
    if not items:
        notes.append(f"pattern_type {ptype or '–'}: 비교할 추가 코드가 없음")

    files: dict[str, tuple[list[java_ast.Method] | None, str]] = {}

    def methods_of(rel: str):
        if rel not in files:
            data, how = read_latest(aosp_root, revision, rel)
            files[rel] = (java_ast.parse_methods_src(data, rel) if data is not None else None, how)
        return files[rel]

    checks: list[dict] = []
    used: set[int] = set()
    for c in changes:
        ms, how = methods_of(c["file"])
        m = find_method(ms, c.get("class", ""), c.get("signature", "")) if ms is not None else None
        mine = [i for i, it in enumerate(items) if it["file"] == c["file"] and it["method"] == c.get("signature")
                and i not in used]
        used.update(mine)
        for i in mine or [None]:
            added = None
            if i is not None:
                it = items[i]
                added = {"kind": it["kind"], "expected": it["expected"],
                         **(search(m, ms, it) if m is not None else
                            {"found": None, "line": None, "checked_in": None, "delegate": None})}
            checks.append({"file": c["file"], "method": f"{c.get('class', '')}.{c.get('signature', '')}",
                           "method_found": m is not None, "source": how, "added_code": added})
    for i, it in enumerate(items):   # changes 에 없는 메서드의 추가 코드 (보통 없음)
        if i in used:
            continue
        ms, how = methods_of(it["file"])
        m = find_method(ms, "", it["method"]) if ms is not None else None
        res = search(m, ms, it) if m is not None else {"found": None, "line": None, "checked_in": None, "delegate": None}
        checks.append({"file": it["file"], "method": it["method"], "method_found": m is not None, "source": how,
                       "added_code": {"kind": it["kind"], "expected": it["expected"], **res}})
        notes.append(f"analysis.changes 에 없는 메서드의 추가 코드: {it['file']}:{it['method']}")

    missing_files = sorted({ch["file"] for ch in checks if ch["source"] == "missing"})
    if missing_files:
        notes.append("작업 트리·git 객체 모두에 없는 파일: " + ", ".join(missing_files))
    delegated = [ch["added_code"]["delegate"] for ch in checks
                 if ch["added_code"] and ch["added_code"]["checked_in"] == "delegate_1hop"]
    if delegated:
        notes.append("추가 코드를 원래 메서드가 부르는 같은 파일 메서드에서 찾음: " + ", ".join(delegated))

    if cands is None:
        hits = None
        notes.append("candidates.json 없음: C 를 판단할 수 없음")
    else:
        cand_rev = str(cands.get("aosp_revision", "") or "")
        if cand_rev and not (revision.startswith(cand_rev) or cand_rev.startswith(revision)):
            # 다른 revision 을 스캔한 후보 수로는 '원래 위치 재탐지 0건'(C)을 말할 수 없다 (#59 리뷰)
            hits = None
            notes.append(f"candidates.json aosp_revision({cand_rev[:12]}) 이 확인한 revision({revision[:12]}) 과 달라 "
                         "후보 수를 판정에 쓰지 않음: C 를 판단할 수 없음")
        else:
            original = {(c["file"], c.get("signature", "").split("(")[0]) for c in changes}
            hits = sum(1 for x in cands.get("candidates", [])
                       if (x.get("location", {}).get("file"), str(x.get("location", {}).get("method", "")).split("(")[0])
                       in original)

    a = bool(checks) and all(ch["method_found"] for ch in checks)
    b = bool(items) and all(ch["added_code"]["found"] is not None for ch in checks if ch["added_code"])
    c_ok = hits == 0
    verdict = decide(a, b, c_ok) if items and hits is not None else UNKNOWN

    result = {
        "cve_id": cve,
        "aosp_revision": revision,
        "verdict": verdict,
        "checks": checks,
        "rule_hits_at_original": hits,
        "change_id": source.get("change_id", ""),
        "notes": notes,
        "generated_by": GENERATED_BY,
    }
    if verdict == SUSPECT:   # L5: 아직 패치되지 않은 것으로 보이는 위치는 남기지 않는다
        result["checks"] = []
        result["notes"] = [L5_NOTE]
    return result


# --------------------------------------------------------------------------- CLI


def default_cves(root: Path) -> list[str]:
    out = root / "examples" / "output"
    return sorted(d.name for d in out.iterdir()
                  if d.is_dir() and d.name.startswith("CVE-") and (root / "patterns" / f"{d.name}.json").is_file())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--root", default=str(ROOT), help="리포 루트 (patterns/, sources/, examples/output/)")
    ap.add_argument("--aosp-root", default=DEFAULT_AOSP, help="스캔 대상 소스 (리포 루트 기준 또는 절대 경로)")
    ap.add_argument("--revision", default=DEFAULT_REVISION, help="고정 revision (40자 또는 앞 7자 이상)")
    ap.add_argument("--cve", action="append", help="CVE ID (여러 번 가능). 없으면 examples/output 의 대표 CVE 전부")
    args = ap.parse_args(argv)

    root = Path(args.root)
    aosp_root = Path(args.aosp_root)
    if not aosp_root.is_absolute():
        aosp_root = root / aosp_root
    try:
        head = verify_aosp_snapshot(aosp_root, args.revision)
    except SnapshotError as e:
        print(f"중단: {e}", file=sys.stderr)
        return 2

    for cve in args.cve or default_cves(root):
        result = check_cve(cve, root, aosp_root, head)
        path = root / "examples" / "output" / cve / "latest_check.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(result, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        if result["verdict"] == SUSPECT:
            print(f"{cve}\t{result['verdict']}")
            continue
        checked = sorted({ch["added_code"]["checked_in"] or "-" for ch in result["checks"] if ch["added_code"]})
        sources = sorted({ch["source"] for ch in result["checks"]})
        print(f"{cve}\t{result['verdict']}\tchecked_in={','.join(checked) or '-'}\tsource={','.join(sources)}"
              f"\trule_hits_at_original={result['rule_hits_at_original']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
