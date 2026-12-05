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
- effect: 반환 타입이 void → throws (실패 시 예외), sanitizer → returns_value, 그 밖 → returns_result
  (결과를 조건문에서 보고 조기 종료해야 막힘)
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


def classify(api: str, params: list[tuple[str, str]], returns: str, identity: bool, sanitizer: bool) -> dict:
    subject = [i for i, (_, n) in enumerate(params) if is_subject(n)]
    if identity:
        mode, effect = "identity", "none"
    elif sanitizer:
        mode, effect = "sanitizer", "returns_value"
    else:
        if not subject and not _CALLER_API.search(api) and not any(_PERM.match(n) for _, n in params):
            # 인자 없이 receiver 를 검사하는 메서드 (예: uri.getEncodedUserInfo(), handle.getAppId())
            subject = ["receiver"]
        mode = "value_check" if subject else "caller"
        effect = "throws" if returns in ("void", "") else "returns_result"
    return {"params": [list(p) for p in params], "returns": returns, "subject": subject,
            "mode": mode, "effect": effect}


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

    root = Path(args.aosp_root)
    pattern = r"\b(" + "|".join(sorted(api_types)) + r")\s*\("
    files = subprocess.run(["grep", "-rlE", pattern, "--include=*.java", str(root)],
                           capture_output=True, text=True).stdout.split()
    sigs: dict[str, dict[tuple, dict]] = {a: {} for a in api_types}
    for f in sorted(files):
        if re.search(r"(^|/)(tests?|testing|mock\w*)/", str(Path(f).relative_to(root))):   # 테스트·목 코드 제외
            continue
        try:
            methods = parse_methods(f, str(Path(f).relative_to(root)))
        except (OSError, ValueError):
            continue
        for m in methods:
            if m.name not in sigs:
                continue
            key = tuple(m.params)
            if key not in sigs[m.name]:
                entry = classify(m.name, m.params, m.return_type, m.name in identity_apis, m.name in sanitizers)
                entry["declared_in"] = [f"{m.file}#{m.simple_cls}"]
                sigs[m.name][key] = entry
            elif len(sigs[m.name][key]["declared_in"]) < 3:
                sigs[m.name][key]["declared_in"].append(f"{m.file}#{m.simple_cls}")

    # 고정 revision 에 아직 없는(더 나중에 추가된) API 의 선언은 사전에 손으로 적어 둔 것을 쓴다
    for t, spec in gd["types"].items():
        for api, extra in spec.get("extra_signatures", {}).items():
            for e in extra:
                params = [tuple(p) for p in e["params"]]
                if tuple(params) not in sigs.setdefault(api, {}):
                    entry = classify(api, params, e["returns"], api in identity_apis, api in sanitizers)
                    entry["declared_in"] = [e["source"]]
                    sigs[api][tuple(params)] = entry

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
