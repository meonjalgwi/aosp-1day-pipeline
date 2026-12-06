"""Guard 사전의 API 마다 "어떻게 막는지" 를 AOSP 소스의 실제 선언에서 뽑아 config/guard_semantics.json 을 만든다.

!! 다시 실행해야 하는 때 !!
- config/guard_dictionary.json 의 API 를 추가·삭제·수정했을 때
- 스캔 대상 AOSP revision 이 바뀌었을 때 (예: #53 에서 android17-qpr2-release 로 고정)
사전과 이 파일이 어긋나면 tests/test_guard_semantics.py 가 실패한다. guard_semantics.json 은 손으로 고치지 않는다.

사람이 API 별 인자 위치를 손으로 적지 않고, 소스의 선언(파라미터 타입·이름, 반환 타입)에서 정한다.

    python scripts/build_guard_semantics.py --aosp-root aosp/frameworks/base [--revision <커밋>]

판정 규칙
- subject (검사 대상 인자): 파라미터 이름이 호출자·대상 신원(uid, pid, user, package, uri, attributionSource ...)
  을 가리키면 검사 대상. 권한 이름·op·메시지·플래그 같은 "무엇을 검사할지" 인자는 제외.
- mode:
  - guard_dictionary.json 의 identity_only 유형 → identity
  - sanitizers 에 적힌 API → sanitizer (검사한 값을 돌려줌)
  - subject 가 없음 → caller (호출자 자체를 검사). 단, 이름에 Calling·Caller·Shell 등이 없고 권한 인자도 없으면
    receiver 를 검사하는 것으로 보고 subject = ["receiver"] (예: uri.getEncodedUserInfo())
  - subject 가 있음 → value_check
  - condition_apis (getCallingUid 처럼 신원 값을 가져오는 API) → identity_source (호출만으로는 Guard 아님)
- effect:
  - void 이고 본문에 throw 가 있거나, throws 로 확인된 Guard 나 같은 파일의 throw 하는 메서드를 부름 → throws
  - void 인데 위 근거가 없음(추상 선언 포함) → unknown (보호로 인정하지 않음)
  - sanitizer → returns_value, 그 밖 → returns_result (조건문에서 보고 조기 종료해야 막힘)
- 같은 파라미터 타입의 선언은 하나로 합친다 (구현체에 근거가 있으면 추상 선언도 같은 effect).
- 소스에서 선언을 찾은 API 는 사전의 extra_signatures 를 쓰지 않는다.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from aosp1day.analysis.java_ast import parse_methods  # noqa: E402

DICT = ROOT / "config" / "guard_dictionary.json"
OUT = ROOT / "config" / "guard_semantics.json"

# "무엇을" 검사할지 정하는 인자 (검사 대상이 아님)
_NOT_SUBJECT = re.compile(
    r"(?i)^(perm(ission)?(name|s|trees)?|permname|op|appop|message|msg|reason|what|func(tion)?|method(name)?|"
    r"name|(mode)?flags|exported|require\w*|check\w*|startifmodedefault|\w*datadelivery|skipproxyoperation|"
    r"printlog|allow\w*|token|callertoken|context|service|action|\w*attributiontag|i|dumppackage|"
    r"caller|tag|pw|prefix)$")   # caller·tag 는 로그용 이름 문자열 (예: enforceNotIsolatedCaller(String caller))
# 신원·대상을 가리키는 인자
_SUBJECT = re.compile(r"(?i)(uid|pid|user|package|pkg|uri|url|attributionsource|identity|caller|owner|"
                      r"component|icon|grant|source|target)")


# 이름에 "호출자" 가 드러나는 API (인자가 없어도 호출자 자체를 검사)
_CALLER_API = re.compile(r"Calling|Caller|Shell|SystemOrRoot|Self|Permission")
_PERM = re.compile(r"(?i)^perm(ission)?(name)?$")


def is_subject(name: str) -> bool:
    return bool(_SUBJECT.search(name)) and not _NOT_SUBJECT.match(name)


def classify(api: str, params: list[tuple[str, str]], returns: str, identity: bool, sanitizer: bool,
             source: bool = False, throws_evidence: bool = False) -> dict:
    subject = [i for i, (_, n) in enumerate(params) if is_subject(n)]
    if identity:
        mode, effect = "identity", "none"
    elif source:
        mode, effect = "identity_source", "returns_result"
    elif sanitizer:
        mode, effect = "sanitizer", "returns_value"
    else:
        if not subject and not _CALLER_API.search(api) and not any(_PERM.match(n) for _, n in params):
            # 인자 없이 receiver 를 검사하는 메서드 (예: uri.getEncodedUserInfo(), handle.getAppId())
            subject = ["receiver"]
        mode = "value_check" if subject else "caller"
        if returns in ("void", ""):
            effect = "throws" if throws_evidence else "unknown"
        else:
            effect = "returns_result"
    return {"params": [list(p) for p in params], "returns": returns, "subject": subject,
            "mode": mode, "effect": effect}


def _throws_evidence(m, throws_apis: set[str], local_throw: set[str]) -> bool:
    """본문에 throw 가 있거나, throws 로 확인된 사전 API 또는 같은 파일의 throw 하는 메서드를 부른다."""
    body = m.body_text() or ""
    if not body:
        return False
    if re.search(r"\bthrow\b", body):
        return True
    return any(c.name in throws_apis or (c.name in local_throw and c.name != m.name) for c in m.calls())


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--aosp-root", required=True, help="frameworks/base 소스 루트")
    ap.add_argument("--revision", default="", help="기록용 소스 revision (브랜치@커밋)")
    ap.add_argument("--out", default=str(OUT))
    args = ap.parse_args(argv)

    gd = json.loads(DICT.read_text(encoding="utf-8"))
    api_types: dict[str, list[str]] = {}
    for t, spec in gd["types"].items():
        for a in spec.get("apis", []) + spec.get("condition_apis", []):
            api_types.setdefault(a, []).append(t)
    sanitizers = {a for spec in gd["types"].values() for a in spec.get("sanitizers", [])}
    identity_apis = {a for spec in gd["types"].values() if spec.get("identity_only")
                     for a in spec.get("apis", [])}

    sources = {a for spec in gd["types"].values() for a in spec.get("condition_apis", [])}
    root = Path(args.aosp_root)
    name_re = re.compile(r"\b(" + "|".join(sorted(api_types, key=len, reverse=True)) + r")\s*\(")
    test_re = re.compile(r"(^|/)(tests?|testing|mock\w*)/")
    found: list[tuple[str, object, set]] = []     # (api, Method, 같은 파일의 throw 하는 메서드 이름)
    for f in sorted(root.rglob("*.java")):         # grep 없이 Python 으로 (Windows 에서도 같은 결과)
        rel = f.relative_to(root).as_posix()
        if test_re.search(rel):
            continue
        try:
            if not name_re.search(f.read_text(encoding="utf-8", errors="replace")):
                continue
            methods = parse_methods(f, rel)
        except (OSError, ValueError):
            continue
        # 같은 파일 안 메서드 중 본문에 throw 가 있는 것 (예: ContextImpl.enforceForUri)
        local_throw = {x.name for x in methods if re.search(r"\bthrow\b", x.body_text() or "")}
        found.extend((m.name, m, local_throw) for m in methods if m.name in api_types)

    # void 메서드의 throws 근거: 본문의 throw, 또는 throws 로 확인된 사전 API 호출 (몇 번 반복해 전파)
    throws_apis: set[str] = set()
    for _ in range(3):
        for api, m, local in found:
            if m.return_type in ("void", "") and _throws_evidence(m, throws_apis, local):
                throws_apis.add(api)

    sigs: dict[str, dict[tuple, dict]] = {a: {} for a in api_types}
    for api, m, local in found:
        key = tuple(t for t, _ in m.params)        # 파라미터 이름이 달라도 타입이 같으면 같은 선언
        evidence = _throws_evidence(m, throws_apis, local)
        entry = classify(api, m.params, m.return_type, api in identity_apis, api in sanitizers,
                         api in sources, evidence)
        loc = f"{m.file}#{m.simple_cls}"
        cur = sigs[api].get(key)
        if cur is None:
            entry["declared_in"] = [loc]
            sigs[api][key] = entry
            continue
        if cur["effect"] == "unknown" and entry["effect"] == "throws":   # 구현체 근거로 추상 선언 보완
            cur["effect"] = "throws"
        if len(cur["declared_in"]) < 3 and loc not in cur["declared_in"]:
            cur["declared_in"].append(loc)

    # 고정 revision 에 아직 없는(더 나중에 추가된) API 만 사전의 손으로 적은 선언을 쓴다
    for t, spec in gd["types"].items():
        for api, extra in spec.get("extra_signatures", {}).items():
            if sigs.get(api):
                continue
            for e in extra:
                params = [tuple(p) for p in e["params"]]
                entry = classify(api, params, e["returns"], api in identity_apis, api in sanitizers,
                                 api in sources, e.get("throws", False))
                entry["declared_in"] = [e["source"]]
                sigs.setdefault(api, {})[tuple(t for t, _ in params)] = entry

    out = {
        "version": "0.1",
        "description": "build_guard_semantics.py 가 AOSP 소스 선언에서 만든 파일. 손으로 고치지 말고 다시 생성한다.",
        "source": {"aosp_root": str(root), "revision": args.revision},
        "regenerate": {"when": "guard_dictionary.json 의 API 를 바꿨을 때, 또는 스캔 대상 AOSP revision 이 바뀌었을 때",
                       "command": "python scripts/build_guard_semantics.py --aosp-root aosp/frameworks/base "
                                  "--revision <브랜치@커밋>"},
        "apis": {a: {"types": api_types.get(a, []), "signatures": list(v.values())}
                 for a, v in sorted(sigs.items())},
    }
    missing = [a for a, v in sigs.items() if not v]
    if missing:
        out["missing"] = missing
    Path(args.out).write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"[guard-semantics] {len(sigs)} APIs, {sum(len(v) for v in sigs.values())} signatures -> {args.out}")
    if missing:
        print(f"[guard-semantics] 선언을 찾지 못함: {', '.join(missing)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
