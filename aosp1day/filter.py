"""논리 필터: M3 도달성 결과를 받아, 근거가 있는 경우에만 후보를 뺀다 (설명 가능한 규칙, AI 없음).

빼는 이유 (filters.logic.reasons):
- DUPLICATE          같은 규칙·같은 메서드의 다른 줄이 이미 후보 (줄 번호가 가장 앞선 것만 남김)
- REACH_NONE         M3: 호출자를 끝까지 따라갔지만 앱 진입점이 없음
- REACH_GUARDED      M3: 찾은 진입점 경로가 모두 필요한 검사를 지남
- SUPERSEDED_RULE    패치 이후 플랫폼이 같은 문제를 전체적으로 막은 규칙 (SUPERSEDED 표)
- ENTRY_SYSTEM_ONLY  M3 가 찾은 열린·제한 경로가 모두, 다음 호출 전에 일반 앱을 막는 검사를 지남:
                     시스템 UID 비교 후 중단, signature·privileged 권한 검사, enforceCallerIsSystem 류

unknown(판단 보류)은 빼지 않는다. 원래 tp 가 unknown 쪽에서 나왔다 (미탐을 만들지 않기 위해).
"""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from .analysis.java_ast import Method, parse_methods

# 패치 이후 플랫폼 전체 완화로 Android 17 에서는 뜻이 없어진 규칙
SUPERSEDED = {
    "CVE-2023-21081-api_usage": "Android 15 이후 시스템이 보내는 PendingIntent 는 기본 BAL 불허 "
                                "(PendingIntentRecord.getDefaultBackgroundStartPrivileges)",
    "CVE-2023-40079-api_usage": "Android 15 이후 시스템이 보내는 PendingIntent 는 기본 BAL 불허 "
                                "(PendingIntentRecord.getDefaultBackgroundStartPrivileges)",
}

ANDROID_NS = "{http://schemas.android.com/apk/res/android}"
_SYSTEM_UID = (r"(?:(?:android\.os\.)?Process\.(?:SYSTEM|ROOT|PHONE|BLUETOOTH|NFC|SHELL|CAMERASERVER|AUDIOSERVER|"
               r"MEDIA|NETWORK_STACK|WIFI|SE|NETWORK_STACK|\w+SERVER|\w+_SERVICE)_UID|(?:Process\.)?myUid\(\)|"
               r"SYSTEM_UID|ROOT_UID|mSystemUid|sSystemUid)")
_CALLING_UID = r"(?:(?:Binder|IPCThreadState|mInjector)\.)?getCallingUid\(\)"
_EXIT = r"(?:throw\s+new\s+\w*(?:Security|IllegalState|IllegalArgument|Unsupported)\w*Exception|return\b)"
_SYSTEM_NAME = re.compile(r"\b(?:enforce|assert|check)\w*?System(?:Or\w+|Uid|Caller|Server|Process|Only)?\s*\(|"
                          r"\benforceSystemOrRoot\w*\s*\(|\benforce(?:Calling)?(?:Shell|Root)\w*\s*\(")
_PERM_CALL = re.compile(r"\b(enforce\w*Permission\w*|check\w*Permission\w*)\s*\(\s*([^;]*?)\)\s*;?", re.S)
_PERM_NAME = re.compile(r"(?:android\.)?Manifest\.permission\.(\w+)|\"android\.permission\.(\w+)\"|\bpermission\.(\w+)\b")
_ENFORCE_ANN = re.compile(r"@(?:android\.annotation\.)?EnforcePermission\s*\(([^)]*)\)")


def load_protection(root: Path) -> dict[str, str]:
    """core/res/AndroidManifest.xml 의 권한 이름(짧은 이름) -> protectionLevel."""
    p = root / "core/res/AndroidManifest.xml"
    if not p.is_file():
        return {}
    out = {}
    for el in ET.parse(p).getroot().iter("permission"):
        name = el.get(f"{ANDROID_NS}name") or ""
        lvl = el.get(f"{ANDROID_NS}protectionLevel") or "normal"
        if name.startswith("android.permission."):
            out[name.rsplit(".", 1)[1]] = lvl
    return out


def _privileged(level: str) -> bool:
    parts = set(level.split("|"))
    # appop·development·instant 처럼 일반 앱이 받을 수 있는 경로가 붙으면 제외
    # role(기본 전화·SMS 앱 등)·knownSigner(지정 인증서로 서명한 외부 앱)는 일반 앱도 받을 수 있어 보수적으로 제외
    return bool(parts & {"signature", "signatureOrSystem", "privileged", "internal"}) and not (
        parts & {"normal", "dangerous", "appop", "development", "runtime", "instant", "pre23",
                 "role", "knownSigner"})


class RouteChecker:
    def __init__(self, root: Path, protection: dict[str, str] | None = None) -> None:
        self.root = Path(root)
        self.protection = load_protection(self.root) if protection is None else protection
        self._cache: dict[str, list[Method]] = {}

    def _method(self, file: str, signature: str, line: int) -> Method | None:
        if file not in self._cache:
            p = self.root / file
            self._cache[file] = parse_methods(p, file) if p.is_file() else []
        cands = [m for m in self._cache[file] if m.start_line <= line <= m.end_line]
        name = signature.split("(")[0].split(".")[-1]
        return next((m for m in cands if m.signature == signature), None) or next(
            (m for m in cands if m.name == name), None)

    def _perm_privileged(self, text: str) -> list[str]:
        names = [a or b or c for a, b, c in _PERM_NAME.findall(text)]
        return [n for n in names if n in self.protection and _privileged(self.protection[n])]

    def restriction(self, file: str, signature: str, line: int) -> str | None:
        """메서드 안에서 line(다음 hop 호출) 앞에 일반 앱을 막는 검사가 있으면 근거 문자열."""
        m = self._method(file, signature, line)
        if m is None:
            return None
        text = m.text
        lines = text.splitlines()
        cut = max(0, line - m.start_line)
        before = "\n".join(lines[:cut])
        # 어노테이션 @EnforcePermission(X)
        ann = _ENFORCE_ANN.search(text.split("{", 1)[0])
        if ann and self._perm_privileged(ann.group(1)):
            return f"@EnforcePermission({','.join(self._perm_privileged(ann.group(1)))})"
        # getCallingUid 를 대입받은 이름
        uid_names = {_CALLING_UID}
        for nm in re.findall(rf"\b(\w+)\s*=\s*{_CALLING_UID}", before):
            uid_names.add(rf"\b{re.escape(nm)}\b")
        uid = "(?:" + "|".join(uid_names) + ")"
        cmp1 = rf"(?:UserHandle\.getAppId\(\s*{uid}\s*\)|{uid})\s*!=\s*{_SYSTEM_UID}"
        cmp2 = rf"{_SYSTEM_UID}\s*!=\s*(?:UserHandle\.getAppId\(\s*{uid}\s*\)|{uid})"
        cond = rf"if\s*\(\s*(?:{cmp1}|{cmp2})(?:\s*&&\s*(?:{cmp1}|{cmp2}))*\s*\)\s*\{{?\s*(?:[^;{{}}]*;\s*)?{_EXIT}"
        if re.search(cond, before, re.S):
            return "시스템 UID 비교 후 중단"
        if _SYSTEM_NAME.search(before):
            return "시스템 전용 검사: " + _SYSTEM_NAME.search(before).group(0).strip(" (")
        for name, args in _PERM_CALL.findall(before):
            priv = self._perm_privileged(args)
            if not priv:
                continue
            if name.startswith("enforce"):
                return f"{name}({','.join(priv)})"
            # check*Permission 은 결과로 막을 때만 (if ... != PERMISSION_GRANTED ... throw/return)
            if re.search(rf"if\s*\([^)]*{re.escape(name)}\s*\([^;]*?\)\s*!=\s*\w*PERMISSION_GRANTED[^;]*?\)\s*\{{?\s*"
                         rf"(?:[^;{{}}]*;\s*)?{_EXIT}", before, re.S) or re.search(
                             rf"if\s*\(\s*!\s*{re.escape(name)}\s*\(", before):
                return f"{name}({','.join(priv)})"
        return None

    def route_blocked(self, route: list[dict]) -> str | None:
        """진입점 → 후보 경로에서, 각 메서드의 다음 호출 앞에 일반 앱을 막는 검사가 하나라도 있으면 근거."""
        for h in route:
            why = self.restriction(h["file"], h["method"], int(h["line"]))
            if why:
                return f"{h['cls'].split('.')[-1]}.{h['method'].split('(')[0]}: {why}"
        return None


def apply(candidates: list[dict], root: Path, *, drop: bool = False) -> tuple[list[dict], dict]:
    checker = RouteChecker(root)
    seen: dict[tuple, int] = {}
    order = sorted(range(len(candidates)), key=lambda i: int(candidates[i].get("line") or 0))
    dup = set()
    for i in order:
        c = candidates[i]
        key = (c.get("rule_id"), c.get("file"), c.get("method"))
        if key in seen:
            dup.add(i)
        else:
            seen[key] = i
    out, stats = [], {}
    for i, c in enumerate(candidates):
        c = dict(c)
        reasons, evidence = [], []
        if i in dup:
            reasons.append("DUPLICATE")
        status = c.get("reachability")
        if status == "none":
            reasons.append("REACH_NONE")
        elif status == "guarded":
            reasons.append("REACH_GUARDED")
        if c.get("rule_id") in SUPERSEDED:
            reasons.append("SUPERSEDED_RULE")
            evidence.append(SUPERSEDED[c["rule_id"]])
        r = (c.get("filters") or {}).get("reach") or {}
        routes = (r.get("open_routes") or []) + (r.get("restricted_routes") or [])
        if status in ("resolved", "restricted") and routes and "open_routes" in r:
            why = [checker.route_blocked(rt) for rt in routes]
            if all(why):
                reasons.append("ENTRY_SYSTEM_ONLY")
                evidence.extend(sorted(set(why))[:5])
        c.setdefault("filters", {})
        c["filters"] = dict(c["filters"], logic={"drop": bool(reasons), "reasons": reasons, "evidence": evidence})
        for rs in reasons or ["KEEP"]:
            stats[rs] = stats.get(rs, 0) + 1
        if drop and reasons:
            continue
        out.append(c)
    stats["kept"] = len([c for c in out if not c["filters"]["logic"]["drop"]])
    return out, stats
