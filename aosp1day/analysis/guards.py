"""Guard 사전(config/guard_dictionary.json) 로드와 호출 하나의 Guard 유형·동작 방식 판정."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from .java_ast import Call
from .javatypes import arity_ok, select_overload

DEFAULT_PATH = Path(__file__).resolve().parents[2] / "config" / "guard_dictionary.json"
ROOT = Path(__file__).resolve().parents[2]


@dataclass
class GuardDictionary:
    types: dict[str, dict]
    priority: list[str]
    ignore_calls: set[str]
    ignore_receivers: set[str]
    semantics: dict[str, dict] = field(default_factory=dict)   # API -> {"signatures": [...]}

    @classmethod
    def load(cls, path: Path | str | None = None) -> "GuardDictionary":
        path = Path(path or DEFAULT_PATH)
        data = json.loads(path.read_text(encoding="utf-8"))
        sem_path = ROOT / data["semantics_file"] if data.get("semantics_file") else None
        if sem_path is not None and not sem_path.is_file():
            sem_path = path.parent / Path(data["semantics_file"]).name
        semantics = json.loads(sem_path.read_text(encoding="utf-8"))["apis"] if sem_path and sem_path.is_file() else {}
        return cls(types=data["types"], priority=data["priority"],
                   ignore_calls=set(data.get("ignore_calls", [])),
                   ignore_receivers=set(data.get("ignore_receivers", [])),
                   semantics=semantics)

    def behavior(self, call: Call) -> dict:
        """호출 하나가 어떻게 막는지: mode·effect·subject(인자 번호 또는 "receiver").

        AOSP 선언(guard_semantics.json) 중 인자 수가 맞는 것을 고르고, 여러 개면 인자 타입으로 오버로드를 고른다.
        그래도 여러 개면 가장 많은 mode·effect 를 쓰고 subject 는 합친다(놓치지 않는 쪽). 선언이 없으면 빈 dict.
        """
        sigs = [x for x in self.semantics.get(call.name, {}).get("signatures", [])
                if arity_ok(len(call.args), [t for t, _ in x["params"]])]
        if not sigs:
            return {}
        best = select_overload(list(call.arg_types), [[t for t, _ in x["params"]] for x in sigs])
        picked = [sigs[i] for i in best] or sigs
        mode = Counter(x["mode"] for x in picked).most_common(1)[0][0]
        effect = Counter(x["effect"] for x in picked).most_common(1)[0][0]
        subject: list = []
        for x in picked:
            for i in x["subject"]:
                if i not in subject:
                    subject.append(i)
        return {"mode": mode, "effect": effect, "subject": subject,
                "signature": [n for _, n in picked[0]["params"]] if len(picked) == 1 else None}

    def match(self, call: Call) -> list[str]:
        """호출 이름이 사전에 있으면 Guard 유형 목록. condition_apis 는 조건식 안일 때만."""
        out = []
        for t, spec in self.types.items():
            if call.name in spec.get("apis", ()):
                out.append(t)
            elif call.in_condition and call.name in spec.get("condition_apis", ()):
                out.append(t)
        return out

    def is_guard_api(self, name: str) -> bool:
        return any(name in s.get("apis", ()) or name in s.get("condition_apis", ())
                   for s in self.types.values())

    def is_identity_only(self, t: str) -> bool:
        return bool(self.types.get(t, {}).get("identity_only"))

    def apply_suppression(self, types: set[str]) -> set[str]:
        """같은 호출 지점에서 상위 유형이 하위 유형을 덮는다 (예: UID_PACKAGE_BINDING > CALLER_UID)."""
        out = set(types)
        for t in types:
            out -= set(self.types.get(t, {}).get("suppresses", ()))
        return out

    def is_noise(self, call: Call) -> bool:
        root = call.receiver.split(".")[0] if call.receiver else ""
        return call.name in self.ignore_calls or root in self.ignore_receivers

    def order(self, types) -> list[str]:
        rank = {t: i for i, t in enumerate(self.priority)}
        return sorted(types, key=lambda t: rank.get(t, len(rank)))
