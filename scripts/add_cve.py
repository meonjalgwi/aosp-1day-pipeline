#!/usr/bin/env python3
"""새 CVE 를 도구 입력(sources/<CVE>/)으로 추가한다.

공개 패치 커밋 해시만 알면 로컬 frameworks/base 저장소에서 패치 전·후 원본과 diff 를 꺼내
sources/README.md 와 같은 구조로 저장한다. 이후 extract → validate-rule → scan-rules 로 이어진다.

    python scripts/add_cve.py CVE-2024-0053 --commit 74b03835a7fa --repo aosp/frameworks/base \
        --bulletin https://source.android.com/docs/security/bulletin/2024-03-01

- 커밋이 로컬에 없으면 `git fetch origin <commit>` 을 먼저 시도한다 (blob:none 클론도 동작).
- 기본으로 .java/.kt/.aidl 파일만 넣는다 (--all-files 로 전체).
- 이미 있는 sources/<CVE> 는 --force 없이는 덮어쓰지 않는다.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from datetime import date
from pathlib import Path

CODE_EXT = (".java", ".kt", ".aidl")


def git(repo: Path, *args: str, binary: bool = False):
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if out.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} 실패: {out.stderr.decode(errors='replace').strip()}")
    return out.stdout if binary else out.stdout.decode("utf-8", errors="replace")


def ensure_commit(repo: Path, commit: str) -> str:
    try:
        return git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").strip()
    except RuntimeError:
        print(f"[add_cve] 로컬에 {commit} 이 없어 origin 에서 받습니다", file=sys.stderr)
        git(repo, "fetch", "--depth=2", "origin", commit)
        return git(repo, "rev-parse", "--verify", f"{commit}^{{commit}}").strip()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("cve")
    ap.add_argument("--commit", required=True, help="패치 커밋 해시 (공지의 AOSP 링크)")
    ap.add_argument("--repo", required=True, help="frameworks/base git 저장소 경로")
    ap.add_argument("--parent", help="부모 커밋 (기본: <commit>^)")
    ap.add_argument("--bulletin", default="", help="보안 공지 URL")
    ap.add_argument("--files", nargs="*", help="넣을 파일 (기본: 변경된 .java/.kt/.aidl 전부)")
    ap.add_argument("--all-files", action="store_true", help="확장자와 상관없이 변경 파일 전부")
    ap.add_argument("--out-root", default="sources")
    ap.add_argument("--force", action="store_true")
    a = ap.parse_args(argv)

    repo = Path(a.repo)
    if not (repo / ".git").exists() and not repo.joinpath("HEAD").exists():
        print(f"git 저장소가 아닙니다: {repo}", file=sys.stderr)
        return 2
    out = Path(a.out_root) / a.cve
    if out.exists() and not a.force:
        print(f"이미 있습니다: {out} (덮어쓰려면 --force)", file=sys.stderr)
        return 2

    commit = ensure_commit(repo, a.commit)
    parent = ensure_commit(repo, a.parent) if a.parent else git(repo, "rev-parse", f"{commit}^").strip()
    status = [l.split("\t") for l in git(repo, "diff", "--name-status", parent, commit).splitlines() if "\t" in l]
    changed = [x[-1] for x in status if x[0][0] in "MR"]
    # 추가(A)·삭제(D) 파일은 패치 전/후 한쪽 원본이 없어 넣지 않는다. 조용히 빠지지 않게 이유와 함께 남김 (#77 리뷰)
    one_sided = {x[-1]: ("추가된 파일 (패치 전 원본 없음)" if x[0][0] == "A" else "삭제된 파일 (패치 후 원본 없음)")
                 for x in status if x[0][0] in "AD"}
    files = a.files or [p for p in changed if a.all_files or p.endswith(CODE_EXT)]
    if not files:
        print(f"[add_cve] 넣을 코드 파일이 없습니다 (변경 파일: {changed})", file=sys.stderr)
        return 1

    entries = []
    for p in files:
        before = git(repo, "show", f"{parent}:{p}", binary=True)
        after = git(repo, "show", f"{commit}:{p}", binary=True)
        for side, data in (("before", before), ("after", after)):
            dst = out / side / p
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(data)
        entries.append({"path": p, "before": f"before/{p}", "before_sha256": hashlib.sha256(before).hexdigest(),
                        "after": f"after/{p}", "after_sha256": hashlib.sha256(after).hexdigest()})

    (out / "patch.diff").write_bytes(git(repo, "diff", parent, commit, "--", *files, binary=True))
    meta = git(repo, "show", "-s", "--format=%s%x00%aI%x00%cI%x00%b", commit).split("\x00")
    change_id = next((l.split(":", 1)[1].strip() for l in meta[3].splitlines() if l.startswith("Change-Id:")), "")
    bugs = ",".join(l.split(":", 1)[1].strip() for l in meta[3].splitlines() if l.startswith("Bug:"))
    doc = {
        "cve": a.cve, "repository": "platform/frameworks/base", "commit": commit, "parent_commit": parent,
        "commit_url": f"https://android.googlesource.com/platform/frameworks/base/+/{commit}",
        "subject": meta[0].strip(), "change_id": change_id, "authored_at": meta[1], "committed_at": meta[2],
        "bulletin": a.bulletin, "bug_ids_in_commit": bugs, "changed_files": entries,
        "hash_basis": "Git 에 저장된 원본 바이트의 SHA-256", "diff": "patch.diff",
        "fetched_from": str(repo), "fetched_at": date.today().isoformat(), "fetched_by": "scripts/add_cve.py",
        "skipped_files": [{"path": p, "reason": "코드 파일 아님 (--all-files 로 포함)" if not p.endswith(CODE_EXT)
                           else "--files 로 고르지 않음"} for p in changed if p not in files]
                         + [{"path": p, "reason": r} for p, r in one_sided.items()],
    }
    (out / "source.json").write_text(json.dumps(doc, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    print(f"[add_cve] {a.cve}: {len(files)}개 파일 -> {out}")
    for p, r in one_sided.items():
        print(f"  주의: {p} - {r}. 새 헬퍼 파일에 수정이 들어갔다면 규칙이 그 부분을 보지 못합니다", file=sys.stderr)
    print(f"  다음: python -m aosp1day extract {a.cve}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
