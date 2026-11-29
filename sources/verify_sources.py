#!/usr/bin/env python3
"""sources/<CVE>/source.json 의 SHA-256 과 실제 파일을 비교한다.

해시 기준: Git 에 저장된 원본(LF 줄바꿈) 바이트의 SHA-256.
Windows 에서 CRLF 로 체크아웃된 파일은 값이 달라지므로, 그런 경우를 따로 알려 준다.

사용법 (리포 루트에서):
    python sources/verify_sources.py              # 전체 CVE
    python sources/verify_sources.py CVE-2023-40105
표준 라이브러리만 사용한다. 하나라도 다르면 종료 코드 1.
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def check_cve(cve_dir: Path) -> list[str]:
    problems: list[str] = []
    meta_path = cve_dir / "source.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8"))
    for f in meta["changed_files"]:
        for side in ("before", "after"):
            path = cve_dir / f[side]
            if not path.is_file():
                problems.append(f"{cve_dir.name}: 파일 없음 {f[side]}")
                continue
            actual = sha256(path)
            if actual != f[f"{side}_sha256"]:
                hint = ""
                if b"\r\n" in path.read_bytes():
                    hint = " (CRLF 로 바뀜: .gitattributes 적용 후 다시 체크아웃 필요)"
                problems.append(f"{cve_dir.name}: 해시 다름 {f[side]}{hint}")
    if not (cve_dir / meta.get("diff", "patch.diff")).is_file():
        problems.append(f"{cve_dir.name}: patch.diff 없음")
    return problems


def main(argv: list[str]) -> int:
    targets = [ROOT / a for a in argv] if argv else sorted(
        p for p in ROOT.iterdir() if p.is_dir() and (p / "source.json").is_file()
    )
    all_problems: list[str] = []
    for cve_dir in targets:
        problems = check_cve(cve_dir)
        print(f"{cve_dir.name}: {'OK' if not problems else '실패'}")
        all_problems += problems
    for p in all_problems:
        print("  -", p)
    print(f"{len(targets)}건 확인, 문제 {len(all_problems)}건")
    return 1 if all_problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
