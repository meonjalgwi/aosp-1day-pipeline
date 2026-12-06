"""스캔 대상 AOSP 스냅샷 확인 (재현성, dataset/aosp_target.md).

M6 가 스캔을 시작하기 전에 aosp_root 가 설정의 고정 커밋(scan.aosp_revision)과 같은지,
로컬 수정이 없는지 확인한다. 하나라도 어긋나면 스캔하지 않고 SnapshotError 를 낸다.
작업 트리를 바꾸거나 지우지 않는다 (읽기만 함).
"""

from __future__ import annotations

import subprocess
from pathlib import Path


class SnapshotError(RuntimeError):
    """aosp_root 가 고정 스냅샷과 다를 때."""


def _git(aosp_root: Path, *args: str) -> str:
    try:
        out = subprocess.run(
            ["git", "-C", str(aosp_root), *args],
            check=True, capture_output=True, text=True, encoding="utf-8",
        )
    except FileNotFoundError as e:
        raise SnapshotError("git 명령을 찾을 수 없습니다") from e
    except subprocess.CalledProcessError as e:
        raise SnapshotError(
            f"{aosp_root} 에서 git {' '.join(args)} 실패: {e.stderr.strip()} "
            "(scripts/fetch_aosp_target.sh 로 받았는지 확인)"
        ) from e
    return out.stdout


def verify_aosp_snapshot(aosp_root: str | Path, expected_revision: str) -> str:
    """aosp_root 의 HEAD 가 expected_revision 이고 작업 트리가 깨끗하면 실제 HEAD(40자)를 돌려준다.

    - expected_revision 은 40자 전체 또는 앞부분(최소 7자)
    - 불일치·로컬 수정·git 저장소 아님 → SnapshotError
    """
    root = Path(aosp_root)
    if not root.is_dir():
        raise SnapshotError(f"aosp_root 가 없습니다: {root} (scripts/fetch_aosp_target.sh 로 받기)")
    expected = (expected_revision or "").strip().lower()
    if len(expected) < 7:
        raise SnapshotError(f"scan.aosp_revision 이 비었거나 너무 짧습니다: {expected_revision!r}")

    head = _git(root, "rev-parse", "HEAD").strip().lower()
    if not head.startswith(expected):
        raise SnapshotError(
            f"{root} HEAD({head[:12]}) 가 고정 커밋({expected[:12]}) 과 다릅니다. "
            "scripts/fetch_aosp_target.sh 를 다시 실행하세요."
        )

    dirty = _git(root, "status", "--porcelain").strip()
    if dirty:
        first = "\n".join(dirty.splitlines()[:5])
        raise SnapshotError(
            f"{root} 에 로컬 수정이 있습니다 (스캔 결과를 재현할 수 없음). 확인 후 정리하세요:\n{first}"
        )
    return head
