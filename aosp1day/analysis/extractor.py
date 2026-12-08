"""패치 전·후 소스에서 수정 패턴을 뽑는 추출기 (5주차 B, F-201~F-203).

입력: ``sources/<CVE>/{before,after}/<저장소 상대 경로>.java`` (+ 있으면 ``sources/<CVE>/patch.diff``)
출력: ``patterns/<CVE>.json`` - 팀 공통 JSON 형식 (``patch`` / ``vuln_pattern`` / ``rule``).
      ``rule`` 은 C(규칙 템플릿·차분 검증)가 채운다. 추출 세부 결과(변경 메서드, 추가·삭제 조건문,
      호출 API 변화, 추가된 보안 검사, sink 후보)는 ``analysis`` 에 둔다.

판정은 전부 결정적 규칙이다 (LLM 없음). 분류할 수 없으면 추측하지 않고 ``OTHER``.

pattern_type 규칙 (변경 메서드 하나 기준, 위에서부터 처음 맞는 것):
  1. GUARD_ADDITION - 패치 후 Guard 호출 지점(유형, 호출 이름)이 패치 전보다 많아짐.
     같은 변경 묶음(커밋)에 정의된 헬퍼 메서드는 ``follow_depth`` 단계까지 따라가 본문의 Guard 를 센다.
     BINDER_IDENTITY(clearCallingIdentity 류)만 늘어난 것은 Guard 추가로 보지 않는다.
  2. PRECONDITION_ADDITION - 사전에 없는 조건이지만 아래 중 하나가 추가됨 (#41 보강).
     a. then 쪽이 return/throw/continue/break 인 if
     b. 검증 API 호출 문장 (Preconditions.checkArgument·checkState 류, ASSERT_APIS)
     c. 같은 커밋에서 정의·수정된 헬퍼 호출 문장으로, 헬퍼 본문에 a·b 가 있는 것 (예: enforceValidX())
     d. 기존 호출을 새 if 로 감쌈 (패치 전에도 있던 호출이 새 조건 블록 안으로 들어감)
  3. API_REPLACEMENT - 같은 이름의 호출이 인자 수만 바뀌어 빠지고 들어옴.
     (이름이 바뀐 교체·오버라이드 교체·타입만 바뀐 경우는 미지원 → OTHER. 모듈 README "지원 범위와 한계")
  4. OTHER - 그 밖 (형식만 바뀐 경우 ``formatting_only`` 표시).
CVE 전체 pattern_type 는 헬퍼가 아닌 변경 중 가장 높은 것 (GUARD_ADDITION > PRECONDITION_ADDITION > API_REPLACEMENT > OTHER).
"""

from __future__ import annotations

import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .diffparse import FileDiff, diff_files, parse_unified
from .guards import GuardDictionary
from .java_ast import Call, Method, normalize, parse_methods
from .javatypes import TypeHierarchy, is_varargs, select_overload

# 실패하면 예외를 던지는 검증 API (값 검사). 문장으로 쓰일 때만 사전 조건으로 본다.
ASSERT_APIS = {"checkArgument", "checkState", "checkArgumentNonnegative", "checkArgumentPositive",
               "checkArgumentInRange", "checkArgumentFinite", "checkFlagsArgument", "checkStringNotEmpty",
               "checkCollectionElementsNotNull", "checkArrayElementsNotNull", "checkArgumentIsSupported"}

FIX_KINDS = ("GUARD_ADDITION", "PRECONDITION_ADDITION", "API_REPLACEMENT", "OTHER")
# 패치 유형 -> C 의 T1 템플릿 3종 (perm_guard: Guard 없는 Sink, api_guard: API 앞 검사 누락, api_usage: 위험 API 잔존)
TEMPLATE_OF = {"GUARD_ADDITION": "perm_guard", "PRECONDITION_ADDITION": "api_guard",
               "API_REPLACEMENT": "api_usage", "OTHER": None}
SCHEMA_VERSION = "0.1"


@dataclass
class GuardHit:
    type: str
    api: str            # 호출 지점의 메서드 이름 (헬퍼면 헬퍼 이름)
    line: int
    snippet: str
    via: list[str]      # 헬퍼를 따라간 경로, 예: ["enforceCallingPackage", "getPackageUid"]
    receiver: str = ""
    args: list[str] = field(default_factory=list)
    arg_types: list[str] = field(default_factory=list)
    # 어떻게 막는지 (guard_semantics.json, 헬퍼면 헬퍼 선언에서 판정)
    mode: str | None = None          # caller | value_check | sanitizer | identity
    effect: str | None = None        # throws | returns_result | returns_value | none
    subject_args: list[str] = field(default_factory=list)   # 검사 대상 인자의 실제 식
    used_as: str = ""                # statement | condition | value
    effective: bool | None = None    # returns_result 인데 결과를 버리면 False

    def to_dict(self) -> dict:
        d = {"type": self.type, "api": self.api, "receiver": self.receiver, "args": self.args,
             "arg_types": self.arg_types, "mode": self.mode, "effect": self.effect,
             "subject_args": self.subject_args, "used_as": self.used_as, "effective": self.effective,
             "line": self.line, "snippet": self.snippet}
        if self.via:
            d["via_helper"] = " → ".join(self.via)
        return d


class Extractor:
    def __init__(self, dictionary: GuardDictionary | None = None, follow_depth: int = 2,
                 decl_roots: list[Path | str] = ()) -> None:
        self.gd = dictionary or GuardDictionary.load()
        self.follow_depth = follow_depth
        # 피호출 클래스 선언을 찾을 추가 소스 (예: scripts/fetch_aosp_target.sh 로 받은 aosp/frameworks/base).
        # 패치 소스에는 바뀐 파일만 있어서, 다른 파일에 있는 오버로드 선언은 여기서 찾는다.
        self.decl_roots = [Path(r) for r in decl_roots]
        self._decl_files: dict[str, list[tuple[Path, Path]]] | None = None
        self._decl_cache: dict[Path, list[Method]] = {}

    # --- 진입점 ------------------------------------------------------------

    def extract(self, sources: Path | str, cve_id: str = "", commit: str = "", parent: str = "",
                repository: str = "", inventory: Path | str | None = None) -> dict:
        sources = Path(sources)
        meta = _source_meta(sources)
        if cve_id and meta.get("cve") and meta["cve"] != cve_id:
            raise ValueError(f"SOURCE_CVE_MISMATCH: requested={cve_id} source.json={meta['cve']}")
        cve_id = cve_id or meta.get("cve", "")
        commit = commit or meta.get("commit", "")
        parent = parent or meta.get("parent_commit", "")
        repository = repository or meta.get("repository", "")
        inv = _inventory_patch(inventory, cve_id)
        before_root, after_root = sources / "before", sources / "after"
        diffs = self._load_diffs(sources, before_root, after_root)
        java = sorted(p for p in diffs if p.endswith(".java"))
        skipped = sorted(p for p in diffs if not p.endswith(".java"))

        methods = {"before": {}, "after": {}}
        for side, root in (("before", before_root), ("after", after_root)):
            for rel in java:
                f = root / rel
                methods[side][rel] = parse_methods(f, rel) if f.is_file() else []
        index = {side: self._index(ms) for side, ms in methods.items()}
        self._methods = methods
        # 오버로드 선택에 쓰는 상속 지도: 패치 소스 + 추가 선언 소스
        self._hier = TypeHierarchy([before_root, after_root, *self.decl_roots])

        changes: list[dict] = []
        non_method: list[dict] = []
        for rel in java:
            fd = diffs[rel]
            pairs, loose_removed, loose_added = self._pair_changed(methods["before"][rel], methods["after"][rel], fd)
            for b, a in pairs:
                changes.append(self._analyze(b, a, fd, index))
            non_method.extend(self._non_method(rel, fd, loose_removed, loose_added))

        for i, c in enumerate(changes, 1):
            c["id"] = f"chg-{i}"
        self._mark_helpers(changes)

        primary = [c for c in changes if c["role"] != "helper"] or changes
        kind = next((k for k in FIX_KINDS if any(c["pattern_type"] == k for c in primary)), "OTHER")
        guard_types = self.gd.order({g["type"] for c in changes for g in c["added_guards"]
                                     if not self.gd.is_identity_only(g["type"])})
        return {
            "schema_version": SCHEMA_VERSION,
            "patch": {
                "cve": cve_id,
                "commit": commit,
                "parent_commit": parent,
                "repository": repository,
                "changed_files": sorted(diffs),
                # 기준은 A 의 dataset/cve_inventory.json (#46). 없으면 빈 값
                "support_status": inv.get("support_status", ""),
                "exclude_reason": inv.get("exclude_reason", ""),
            },
            "vuln_pattern": self._vuln_pattern(kind, guard_types, changes),
            "rule": {
                "template_id": "",           # 이하 C 가 채움
                "rule_body": "",
                "before_target_match": False,
                "after_target_match": False,
                "after_other_match_count": 0,
                "validation_status": "",
            },
            "analysis": {
                "generator": "aosp1day.analysis.extractor",
                "sources": str(sources),
                "suggested_template": TEMPLATE_OF[kind],
                "added_guard_types": guard_types,
                "changes": changes,
                "non_method_changes": non_method,
                "skipped_files": skipped,
            },
        }

    # --- 입력 ---------------------------------------------------------------

    def _load_diffs(self, sources: Path, before_root: Path, after_root: Path) -> dict[str, FileDiff]:
        patch = sources / "patch.diff"
        if patch.is_file():
            return parse_unified(patch.read_text(encoding="utf-8", errors="replace"))
        rels = {str(p.relative_to(r)) for r in (before_root, after_root) if r.is_dir()
                for p in r.rglob("*") if p.is_file()}
        out = {}
        for rel in sorted(rels):
            fd = diff_files(before_root / rel, after_root / rel, rel)
            if fd.added or fd.removed:
                out[rel] = fd
        return out

    @staticmethod
    def _index(by_file: dict[str, list[Method]]) -> dict[str, list[Method]]:
        idx: dict[str, list[Method]] = defaultdict(list)
        for ms in by_file.values():
            for m in ms:
                idx[m.name].append(m)
        return idx

    # --- 변경 메서드 찾기 ---------------------------------------------------

    @staticmethod
    def _touched(m: Method, lines: set[int]) -> bool:
        return any(m.start_line <= l <= m.end_line for l in lines)

    def _pair_changed(self, before: list[Method], after: list[Method], fd: FileDiff):
        """변경 줄을 포함하는 메서드를 전·후로 짝짓는다. 가장 안쪽 메서드만 센다."""
        tb = self._innermost(before, fd.removed)
        ta = self._innermost(after, fd.added)
        # 한쪽만 바뀌어도(예: 줄 추가만) 반대쪽 같은 메서드를 찾아 짝지음
        b_by_key = {m.key: m for m in before}
        a_by_key = {m.key: m for m in after}
        keys: list[str] = []
        for m in tb + ta:
            if m.key not in keys:
                keys.append(m.key)
        pairs, used_b, used_a = [], set(), set()
        for k in keys:
            b, a = b_by_key.get(k), a_by_key.get(k)
            pairs.append((b, a))
            used_b.add(k)
            used_a.add(k)
        # 시그니처가 바뀐 메서드: 이름이 같은 removed/added 하나씩이면 짝지음
        only_b = [p for p in pairs if p[1] is None]
        only_a = [p for p in pairs if p[0] is None]
        for pb in list(only_b):
            cands = [pa for pa in only_a if pa[1].name == pb[0].name and pa[1].cls == pb[0].cls]
            if len(cands) == 1:
                pa = cands[0]
                pairs.remove(pb)
                pairs[pairs.index(pa)] = (pb[0], pa[1])
                only_a.remove(pa)
        in_b = {l for m in tb for l in range(m.start_line, m.end_line + 1)}
        in_a = {l for m in ta for l in range(m.start_line, m.end_line + 1)}
        loose_removed = sorted(fd.removed - in_b)
        loose_added = sorted(fd.added - in_a)
        return pairs, loose_removed, loose_added

    def _innermost(self, ms: list[Method], lines: set[int]) -> list[Method]:
        out = []
        for l in sorted(lines):
            hits = [m for m in ms if m.start_line <= l <= m.end_line]
            if hits:
                m = min(hits, key=lambda m: m.end_line - m.start_line)
                if m not in out:
                    out.append(m)
        return out

    def _non_method(self, rel: str, fd: FileDiff, removed: list[int], added: list[int]) -> list[dict]:
        out = []
        for side, lines, texts in (("before", removed, fd.removed_text), ("after", added, fd.added_text)):
            for grp in _groups(lines):
                body = [texts.get(l, "") for l in grp]
                code = [t for t in body if t.strip()]
                if not code:
                    continue                # 빈 줄만 바뀐 것은 기록하지 않는다
                if all(t.strip().startswith("import ") for t in code):
                    kind = "import"
                else:
                    kind = "class_member"   # 필드 선언·형식 변경 등 메서드 밖 코드
                out.append({"file": rel, "side": side, "start_line": grp[0], "end_line": grp[-1],
                            "kind": kind, "snippet": "\n".join(body)})
        return out

    # --- 변경 하나 분석 -----------------------------------------------------

    def _analyze(self, b: Method | None, a: Method | None, fd: FileDiff, index) -> dict:
        ref = a or b
        status = "modified" if (a and b) else ("added" if a else "removed")
        c: dict[str, Any] = {
            "id": "",
            "file": ref.file,
            "class": ref.cls,
            "method": ref.name,
            "signature": ref.signature,
            "params": [{"type": t, "name": n} for t, n in ref.params],
            "status": status,
            "before": _range(b), "after": _range(a),
        }

        cb = b.conditions() if b else []
        ca = a.conditions() if a else []
        add_conds = _multiset_minus(ca, cb, key=lambda x: x.text)
        rem_conds = _multiset_minus(cb, ca, key=lambda x: x.text)
        c["added_conditions"] = [_cond(x) for x in add_conds]
        c["removed_conditions"] = [_cond(x) for x in rem_conds]

        callsb = [x for x in (b.calls() if b else []) if not self.gd.is_noise(x)]
        callsa = [x for x in (a.calls() if a else []) if not self.gd.is_noise(x)]
        add_calls = _multiset_minus(callsa, callsb, key=_call_key)
        rem_calls = _multiset_minus(callsb, callsa, key=_call_key)
        c["added_calls"] = [_call(x) for x in add_calls]
        c["removed_calls"] = [_call(x) for x in rem_calls]
        c["replaced_calls"] = _replaced(rem_calls, add_calls)
        for r, (rb, ra) in zip(c["replaced_calls"], _replaced_pairs(rem_calls, add_calls)):
            r["before_shape"] = self._shape(rb, "before", b)
            r["after_shape"] = self._shape(ra, "after", a)

        gb = self._guards(b, index["before"]) if b else []
        ga = self._guards(a, index["after"]) if a else []
        c["guards_before"] = self.gd.order({g.type for g in gb})
        c["guards_after"] = self.gd.order({g.type for g in ga})
        added_g = _multiset_minus(ga, gb, key=lambda g: (g.type, g.api))
        removed_g = _multiset_minus(gb, ga, key=lambda g: (g.type, g.api))
        # 개수가 늘어난 키에서는 실제로 + 줄에 있는 호출 지점을 근거로 고른다
        added_g = _prefer_lines(added_g, ga, fd.added)
        c["added_guards"] = [g.to_dict() for g in added_g]
        c["removed_guards"] = [g.to_dict() for g in removed_g]

        real_guards = [g for g in added_g if not self.gd.is_identity_only(g.type)]
        early = [x for x in add_conds if x.early_exit]
        pre_calls = self._precondition_calls(add_calls, a, index["after"]) if a else []
        wrapped = _wrapping_conditions(add_conds, a, callsb) if a else []
        c["precondition_calls"] = [dict(_call(x), why=why) for x, why in pre_calls]
        c["wrapping_conditions"] = [_cond(x) for x in wrapped]
        if real_guards:
            kind = "GUARD_ADDITION"
        elif early or pre_calls or wrapped:
            kind = "PRECONDITION_ADDITION"
        elif c["replaced_calls"]:
            kind = "API_REPLACEMENT"
        else:
            kind = "OTHER"
        c["pattern_type"] = kind
        c["formatting_only"] = bool(a and b and normalize(a.text) == normalize(b.text))
        c["role"] = "changed"

        anchor = [g.line for g in real_guards] + [x.line for x in early] + [x.line for x, _ in pre_calls]
        if not early and not pre_calls and wrapped:
            early = wrapped                    # 감싼 if 를 조건 위치로 쓴다 (sink 는 블록 안이라 skip 하지 않음)
            anchor = [x.line for x in wrapped]
        if a and real_guards:
            c["sink_candidates"] = self._sinks(a, min(anchor))
        elif a and wrapped and early is wrapped:
            c["sink_candidates"] = self._sinks(a, min(anchor), include_creations=True,
                                               prefer_vars=_identifiers(" ".join(x.text for x in wrapped)))
        elif a and (early or pre_calls):
            # 추가된 조건이 막는 동작: 조건식의 변수를 쓰는 호출·객체 생성을 우선, if 블록 안 호출은 제외
            c["sink_candidates"] = self._sinks(a, min(anchor), skip=[(x.line, x.end_line) for x in early],
                                               prefer_vars=_identifiers(" ".join(
                                                   [x.text for x in early] + [" ".join(y.args) for y, _ in pre_calls])),
                                               include_creations=True)
        else:
            c["sink_candidates"] = []
        c["evidence"] = {
            "before_snippet": _lines_of(b, fd.removed, fd.removed_text),
            "after_snippet": _lines_of(a, fd.added, fd.added_text),
        }
        return c

    def _precondition_calls(self, added: list[Call], caller: Method, index: dict[str, list[Method]],
                            depth: int | None = None) -> list[tuple[Call, str]]:
        """추가된 호출 중 사전 조건 역할을 하는 문장 (규칙 2b·2c)."""
        depth = self.follow_depth if depth is None else depth
        out = []
        for x in added:
            if x.used_as not in ("statement", ""):
                continue
            if x.name in ASSERT_APIS:
                out.append((x, f"검증 API {x.name}"))
                continue
            if depth <= 0:
                continue
            for h in index.get(x.name, []):
                if h is caller or not _may_call(x, caller, h):
                    continue
                # 검증 헬퍼: 조건이 맞지 않으면 예외를 던지는 메서드 (return 으로만 빠지는 헬퍼는 동작 분기일 수 있어 제외)
                if any(cd.early_exit and cd.exit_kind == "throw" for cd in h.conditions()) \
                        or any(y.name in ASSERT_APIS for y in h.calls()):
                    out.append((x, f"검증 헬퍼 {h.cls.split('.')[-1]}.{h.name}"))
                    break
        return out

    def _guards(self, m: Method, index: dict[str, list[Method]], depth: int | None = None,
                seen: frozenset = frozenset()) -> list[GuardHit]:
        depth = self.follow_depth if depth is None else depth
        hits: list[GuardHit] = []
        seen = seen | {m.key}
        for call in m.calls():
            types: dict[str, list[str]] = {t: [] for t in self.gd.match(call)}
            helper_of: dict[str, tuple[Method, str | None]] = {}
            if depth > 0:
                for h in index.get(call.name, []):
                    if h.key in seen or not _may_call(call, m, h):
                        continue
                    for sub in self._guards(h, index, depth - 1, seen):
                        if not types.get(sub.type):   # 헬퍼 경로가 있으면 근거로 남긴다
                            types[sub.type] = [call.name] + (sub.via or [sub.api])
                            helper_of[sub.type] = (h, sub.effect)
            for t in self.gd.apply_suppression(set(types)):
                beh = _helper_behavior(call, *helper_of[t]) if types[t] else self.gd.behavior(call)
                hits.append(GuardHit(type=t, api=call.name, line=call.line, snippet=call.text,
                                     via=types[t], receiver=call.receiver, args=list(call.args),
                                     arg_types=list(call.arg_types), **_behavior_fields(call, beh, m)))
        return hits

    def _sinks(self, a: Method, anchor_line: int, top: int = 5, skip: list[tuple[int, int]] = (),
               prefer_vars: set[str] = frozenset(), include_creations: bool = False) -> list[dict]:
        calls = a.calls()
        cands = sorted(calls + (a.creations() if include_creations else []), key=lambda x: x.line)
        clear = [x.line for x in calls if x.name in ("clearCallingIdentity",)]
        restore = [x.line for x in calls if x.name in ("restoreCallingIdentity",)]
        regions = [(s, min([r for r in restore if r > s], default=a.end_line)) for s in clear]
        params = {n for _, n in a.params}
        out = []
        for x in cands:
            if x.line <= anchor_line or self.gd.is_noise(x) or self.gd.is_guard_api(x.name):
                continue
            if any(s <= x.line <= e for s, e in skip):
                continue
            in_id = any(s < x.line < e for s, e in regions)
            uses = sorted({p for p in params for arg in x.args if _mentions(arg, p)})
            cond = sorted({v for v in prefer_vars for arg in x.args if _mentions(arg, v)})
            score = 2 * in_id + len(uses) + 2 * bool(cond)
            if score == 0:
                continue
            reasons = []
            if cond:
                reasons.append("추가된 조건의 변수 사용: " + ", ".join(cond))
            if in_id:
                reasons.append("clearCallingIdentity 구간 안")
            if uses:
                reasons.append("메서드 파라미터 사용: " + ", ".join(uses))
            out.append({"call": x.name, "receiver": x.receiver, "args": list(x.args),
                        **self._shape(x, "after", a),
                        "line": x.line, "snippet": x.text, "score": score,
                        "reason": " · ".join(reasons)})
        out.sort(key=lambda s: (-s["score"], s["line"]))
        for i, s in enumerate(out[:top], 1):
            s["rank"] = i
        return out[:top]

    def _shape(self, x: Call, side: str, caller: Method | None) -> dict:
        """호출 형태: 인자 타입 추정과, 패치 소스 안에서 찾은 같은 이름 오버로드 선언.

        C 가 "같은 API 의 같은 오버로드" 만 후보로 보도록 넘기는 값이다.
        - ``overloads``: 피호출 클래스의 같은 이름 메서드 파라미터 타입 목록. 선언을 못 찾으면 null
        - ``params``: 그중 이 호출이 고른 오버로드. 타입을 몰라 여러 개가 동점이면 null
        - ``varargs``: ``params`` 가 가변 인자(T...)로 끝나는가. ``params`` 가 null 이면 null
        """
        name = x.name[4:] if x.name.startswith("new ") else x.name
        own = x.receiver in ("", "this", "super") and not x.name.startswith("new ")
        decls = []
        for ms in self._methods.get(side, {}).values():
            for m in ms:
                if m.name != name:
                    continue
                if own:
                    if caller is not None and m.file == caller.file and \
                            (caller.cls == m.cls or caller.cls.startswith(m.cls + ".")):
                        decls.append(m)
                elif x.receiver_type and m.simple_cls == x.receiver_type:
                    decls.append(m)
        origin = "patch_sources" if decls else ""
        if not decls and not own and x.receiver_type:
            for root, f in self._decl_file_paths().get(x.receiver_type + ".java", []):
                found = [m for m in self._parse_decl(f) if m.name == name and m.simple_cls == x.receiver_type]
                if found:
                    decls, origin = found, f"decl_root:{f.relative_to(root).as_posix()}"
                    break
        overloads = []
        for m in decls:
            ps = [t for t, _ in m.params]
            if ps not in overloads:
                overloads.append(ps)
        params = None
        if overloads:
            best = select_overload(list(x.arg_types), overloads, self._hier)
            params = overloads[best[0]] if len(best) == 1 else None
        return {"receiver_type": x.receiver_type, "arg_types": list(x.arg_types),
                "overloads": overloads or None, "overloads_from": origin or None, "params": params,
                "varargs": is_varargs(params) if params is not None else None}

    def _decl_file_paths(self) -> dict[str, list[tuple[Path, Path]]]:
        if self._decl_files is None:
            self._decl_files = defaultdict(list)
            for root in self.decl_roots:
                for f in sorted(root.rglob("*.java")):
                    self._decl_files[f.name].append((root, f))
        return self._decl_files

    def _parse_decl(self, f: Path) -> list[Method]:
        if f not in self._decl_cache:
            self._decl_cache[f] = parse_methods(f, f.as_posix())
        return self._decl_cache[f]

    def _mark_helpers(self, changes: list[dict]) -> None:
        """다른 변경에서 새로 호출되는 추가 메서드는 helper 로 표시."""
        called = {x["name"] for c in changes for x in c["added_calls"]}
        for c in changes:
            if c["status"] == "added" and c["method"] in called:
                c["role"] = "helper"

    def _vuln_pattern(self, kind: str, guard_types: list[str], changes: list[dict]) -> dict:
        """공통 형식 vuln_pattern. 유형마다 필요한 필드만 채우고 나머지는 null.

        위치가 여러 곳일 수 있는 값(sink, precondition, target_api, unsafe_api, safe_api)은 리스트.
        source 는 정적으로 확정하지 않는다: 변경 메서드 파라미터를 후보로만 남기고, 확정은 ground_truth 에서 한다.
        """
        main = [c for c in changes if c["role"] != "helper" and c["pattern_type"] == kind]
        vp: dict[str, Any] = {"pattern_type": kind, "source": None, "guard": None, "sink": None,
                              "precondition": None, "target_api": None,
                              "unsafe_api": None, "safe_api": None, "evidence": []}

        def loc(c, **kw):
            return {"file": c["file"], "method": c["signature"], **kw}

        def top_sinks():
            return [loc(c, call=s["call"], receiver=s["receiver"], args=s["args"],
                        **{k: s[k] for k in SHAPE_KEYS}, line=s["line"],
                        snippet=s["snippet"], reason=s["reason"])
                    for c in main for s in c["sink_candidates"][:1]]

        if kind == "GUARD_ADDITION":
            vp["source"] = {"status": "candidate",
                            "candidates": [loc(c, params=c["params"]) for c in main]}
            hits = [(c, g) for c in main for g in c["added_guards"] if not self.gd.is_identity_only(g["type"])]
            vp["guard"] = {"types": guard_types, "apis": sorted({g["api"] for _, g in hits}),
                           "locations": [loc(c, **{k: g[k] for k in ("type", "api", "receiver", "args", "arg_types", "mode", "effect",
                                                                     "subject_args", "effective", "line",
                                                                     "snippet", "via_helper")
                                                   if k in g}) for c, g in hits]}
            vp["sink"] = top_sinks()
            vp["evidence"] = [loc(c, side="after", line=g["line"], snippet=g["snippet"], what="added_guard")
                              for c, g in hits]
        elif kind == "PRECONDITION_ADDITION":
            conds = [(c, x) for c in main for x in c["added_conditions"] if x["early_exit"]]
            conds += [(c, {"text": x["snippet"], "line": x["line"], "exit": "throw", "via": x["why"]})
                      for c in main for x in c.get("precondition_calls", [])]
            conds += [(c, dict(x, exit="wrap")) for c in main for x in c.get("wrapping_conditions", [])]
            vp["precondition"] = [loc(c, text=x["text"], line=x["line"], exit=x.get("exit", "")) for c, x in conds]
            vp["target_api"] = top_sinks()
            vp["evidence"] = [loc(c, side="after", line=x["line"], snippet=x["text"], what="added_condition")
                              for c, x in conds]
        elif kind == "API_REPLACEMENT":
            reps = [(c, r) for c in main for r in c["replaced_calls"]]
            vp["unsafe_api"] = [loc(c, name=r["name"], argc=r["before_argc"], receiver=r["before_receiver"],
                                    args=r["before_args"], **r["before_shape"],
                                    line=r["before_line"], snippet=r["before"])
                                for c, r in reps]
            vp["safe_api"] = [loc(c, name=r["name"], argc=r["after_argc"], receiver=r["after_receiver"],
                                  args=r["after_args"], **r["after_shape"],
                                  line=r["after_line"], snippet=r["after"])
                              for c, r in reps]
            vp["evidence"] = [loc(c, side="after", line=r["after_line"], snippet=r["after"], what="replaced_call")
                              for c, r in reps]
        else:
            vp["evidence"] = [loc(c, side="after", snippet=c["evidence"]["after_snippet"], what="diff")
                              for c in changes if not c["formatting_only"]]
        return vp


# --- 작은 도우미 ---------------------------------------------------------------

def _wrapping_conditions(add_conds: list, after: Method, calls_before: list[Call]) -> list:
    """새 if 가 패치 전에도 있던 호출을 감싸는 경우 (규칙 2d). early exit 가 아닌 조건만."""
    names_before = Counter((x.name, len(x.args)) for x in calls_before)
    out = []
    for cd in add_conds:
        if cd.early_exit or cd.kind != "if" or not cd.end_line:
            continue
        inside = [x for x in after.calls() if cd.line < x.line <= cd.end_line and (x.name, len(x.args)) in names_before]
        cond_calls = {x.name for x in after.calls() if x.line == cd.line}
        if any(x.name not in cond_calls for x in inside):
            out.append(cd)
    return out


def _range(m: Method | None) -> dict | None:
    if m is None:
        return None
    return {"start_line": m.start_line, "end_line": m.end_line}


def _cond(x) -> dict:
    d = {"kind": x.kind, "text": x.text, "line": x.line, "end_line": x.end_line, "early_exit": x.early_exit}
    if x.exit_kind:
        d["exit"] = x.exit_kind
    return d


def _call_key(x: Call) -> tuple[str, int]:
    return (x.name, len(x.args))


def _call(x: Call) -> dict:
    return {"name": x.name, "argc": len(x.args), "receiver": x.receiver, "line": x.line, "snippet": x.text}


def _multiset_minus(xs: list, ys: list, key) -> list:
    """xs 에서 ys 에 있는 만큼 뺀 나머지 (순서 유지)."""
    budget = Counter(key(y) for y in ys)
    out = []
    for x in xs:
        k = key(x)
        if budget[k] > 0:
            budget[k] -= 1
        else:
            out.append(x)
    return out


def _prefer_lines(picked: list[GuardHit], all_after: list[GuardHit], added_lines: set[int]) -> list[GuardHit]:
    out = []
    for g in picked:
        same = [h for h in all_after if (h.type, h.api) == (g.type, g.api) and h.line in added_lines
                and h not in out]
        out.append(same[0] if same else g)
    return out


SHAPE_KEYS = ("receiver_type", "arg_types", "overloads", "overloads_from", "params", "varargs")


def _replaced_pairs(removed: list[Call], added: list[Call]) -> list[tuple[Call, Call]]:
    """_replaced 와 같은 순서의 (before 호출, after 호출) 쌍."""
    out = []
    rem_by = defaultdict(list)
    for r in removed:
        rem_by[r.name].append(r)
    for a in added:
        for r in rem_by.get(a.name, []):
            if len(r.args) != len(a.args):
                out.append((r, a))
                rem_by[a.name].remove(r)
                break
    return out


def _replaced(removed: list[Call], added: list[Call]) -> list[dict]:
    return [{"name": a.name, "before_argc": len(r.args), "after_argc": len(a.args),
             "before": r.text, "after": a.text, "before_line": r.line, "after_line": a.line,
             "before_receiver": r.receiver, "before_args": list(r.args),
             "after_receiver": a.receiver, "after_args": list(a.args)}
            for r, a in _replaced_pairs(removed, added)]


def _helper_behavior(call: Call, helper: Method, inner_effect: str | None = None) -> dict:
    """헬퍼 안에서 Guard 를 찾은 경우, 헬퍼 선언·결과 쓰임으로 동작 방식을 정한다.

    인자가 없으면 caller, 있으면 value_check(인자 전부를 검사 대상으로). void 헬퍼는 본문에 throw 가 있거나
    안쪽 Guard 가 throws 일 때만 throws, 아니면 unknown. boolean 이거나 조건식에서 쓰면 returns_result,
    다른 값을 돌려주고 그 값을 쓰면 sanitizer (예: template = sanitizeRemoteView(...)).
    """
    subject = list(range(len(call.args)))
    mode = "value_check" if subject else "caller"
    rt = helper.return_type
    if rt in ("void", ""):
        body = helper.body_text() or ""
        evidence = inner_effect == "throws" or bool(re.search(r"\bthrow\b", body))
        return {"mode": mode, "effect": "throws" if evidence else "unknown", "subject": subject}
    if rt == "boolean" or call.used_as == "condition":
        return {"mode": mode, "effect": "returns_result", "subject": subject}
    if call.used_as == "value":
        return {"mode": "sanitizer", "effect": "returns_value", "subject": subject}
    return {"mode": mode, "effect": "returns_result", "subject": subject}


def _blocking_condition(call: Call, method: Method | None) -> bool:
    """호출이 조기 종료(return·throw 등)하는 if 조건식 안에 있는가."""
    if method is None or call.used_as != "condition":
        return False
    return any(c.kind == "if" and c.early_exit and c.line <= call.line <= max(c.line, c.end_line)
               and call.text in c.text for c in method.conditions())


def _effective(call: Call, beh: dict, method: Method | None) -> bool | None:
    """보호로 인정할 수 있는가. True=인정, False=보호 아님, None=흐름 확인 전 (C 가 판정).

    #58 리뷰 기준:
    - throws: True / unknown·모호: None
    - returns_result: 조건식 True, 결과 버림 False, 값으로 씀 None
    - sanitizer(returns_value): 결과 버림 False, 그 밖은 반환값이 Sink 까지 이어지는지 C 가 확인 (None)
    - identity_source: 조기 종료하는 조건식 안이면 True, 아니면 None
    - identity: False
    """
    mode, effect = beh.get("mode"), beh.get("effect")
    if mode == "identity" or effect == "none":
        return False
    if mode == "identity_source":
        return True if _blocking_condition(call, method) else None
    if effect == "throws":
        return True
    if effect == "returns_result":
        return {"condition": True, "statement": False}.get(call.used_as)
    if effect == "returns_value":
        return False if call.used_as == "statement" else None
    return None


def _behavior_fields(call: Call, beh: dict, method: Method | None = None) -> dict:
    if not beh:
        return {"used_as": call.used_as}
    subject_args = [call.receiver if i == "receiver" else call.args[i]
                    for i in beh.get("subject", []) if i == "receiver" or i < len(call.args)]
    return {"mode": beh["mode"], "effect": beh["effect"], "subject_args": subject_args,
            "used_as": call.used_as, "effective": _effective(call, beh, method)}


def _may_call(call: Call, caller: Method, helper: Method) -> bool:
    """이름이 같은 메서드라도 이 호출이 실제로 그 헬퍼를 부를 수 있는 경우만 따라간다 (#45).

    - receiver 없음 / this / super: 같은 파일의 메서드
    - receiver 가 헬퍼의 클래스 이름 (예: Helper.sanitizeSlice): 그 클래스의 static 메서드
    - 그 밖의 객체 호출(예: getPackageManagerInternal().getPackageUid(...))은 다른 타입일 수 있어 따라가지 않는다
    - 인자 수가 헬퍼 파라미터 수와 맞아야 한다 (오버로드 구분, 가변 인자 허용)
    """
    if not _arity_ok(len(call.args), helper):
        return False
    r = call.receiver
    if r in ("", "this", "super"):
        return helper.file == caller.file
    return r.split(".")[-1] == helper.simple_cls


def _arity_ok(argc: int, helper: Method) -> bool:
    params = helper.params
    if params and params[-1][0].endswith("..."):
        return argc >= len(params) - 1
    return argc == len(params)


_JAVA_WORDS = {"null", "true", "false", "this", "super", "new", "instanceof", "equals", "isEmpty",
               "length", "size", "contains", "get", "getType"}


def _identifiers(text: str) -> set[str]:
    """조건식에서 변수로 보이는 이름 (메서드 호출 이름·상수·키워드 제외)."""
    import re
    names = set(re.findall(r"(?<![\w.])([a-z_]\w*)(?!\s*\()", text))
    return {n for n in names if n not in _JAVA_WORDS}


def _mentions(arg: str, name: str) -> bool:
    import re
    return re.search(rf"(?<![\w.]){re.escape(name)}(?!\w)", arg) is not None


def _groups(lines: list[int]) -> list[list[int]]:
    out: list[list[int]] = []
    for l in lines:
        if out and l == out[-1][-1] + 1:
            out[-1].append(l)
        else:
            out.append([l])
    return out


def _lines_of(m: Method | None, lines: set[int], texts: dict[int, str]) -> str:
    if m is None:
        return ""
    picked = [l for l in sorted(lines) if m.start_line <= l <= m.end_line]
    return "\n".join(f"{l}: {texts.get(l, '')}" for l in picked)


DEFAULT_INVENTORY = Path(__file__).resolve().parents[2] / "dataset" / "cve_inventory.json"


def _source_meta(sources: Path) -> dict:
    """A 의 sources/<CVE>/source.json (커밋·부모·저장소)."""
    f = sources / "source.json"
    try:
        return json.loads(f.read_text(encoding="utf-8")) if f.is_file() else {}
    except (OSError, ValueError):
        return {}


def _inventory_patch(path: Path | str | None, cve_id: str) -> dict:
    """cve_inventory.json 에서 이 CVE 의 patch 블록. 파일이 없거나 CVE 가 없으면 빈 dict."""
    p = Path(path) if path else DEFAULT_INVENTORY
    if not cve_id or not p.is_file():
        return {}
    try:
        cases = json.loads(p.read_text(encoding="utf-8")).get("cases", [])
    except (OSError, ValueError, AttributeError):
        return {}
    for c in cases:
        if c.get("patch", {}).get("cve") == cve_id:
            return c["patch"]
    return {}


def extract_to_file(sources: Path | str, out: Path | str, **kw) -> Path:
    data = Extractor(follow_depth=kw.pop("follow_depth", 2),
                     decl_roots=kw.pop("decl_roots", ())).extract(sources, **kw)
    out = Path(out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return out
