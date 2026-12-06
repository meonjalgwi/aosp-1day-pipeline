"""스냅샷 확인(verify_aosp_snapshot)과 scripts/fetch_aosp_target.sh 의 재현성 검사 (PR #53 리뷰 반영).

실제 AOSP 대신 로컬 임시 git 저장소로 확인한다.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

from aosp1day.snapshot import SnapshotError, verify_aosp_snapshot

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "scripts" / "fetch_aosp_target.sh"

pytestmark = pytest.mark.skipif(shutil.which("git") is None, reason="git 필요")


def git(cwd: Path, *args: str) -> str:
    env = {**os.environ, "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@t",
           "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@t"}
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True,
                          text=True, env=env).stdout.strip()


@pytest.fixture
def remote(tmp_path) -> tuple[Path, str]:
    """services/, core/java/, other/ 가 있는 저장소. 고정 커밋 뒤에 커밋이 하나 더 있음."""
    src = tmp_path / "remote"
    src.mkdir()
    git(src, "init", "-q", "-b", "test-release")
    for rel in ("services/x/A.java", "core/java/y/B.java", "other/C.txt"):
        f = src / rel
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_text("x\n", encoding="utf-8")
    git(src, "add", ".")
    git(src, "commit", "-q", "-m", "pinned")
    pinned = git(src, "rev-parse", "HEAD")
    (src / "services/x/A.java").write_text("x\ny\n", encoding="utf-8")
    git(src, "commit", "-q", "-am", "later")
    git(src, "config", "uploadpack.allowFilter", "true")
    git(src, "config", "uploadpack.allowAnySHA1InWant", "true")
    return src, pinned


# --- verify_aosp_snapshot ----------------------------------------------------

def test_verify_ok_returns_full_head(remote):
    src, _ = remote
    head = git(src, "rev-parse", "HEAD")
    assert verify_aosp_snapshot(src, head) == head
    assert verify_aosp_snapshot(src, head[:8]) == head          # 앞부분만 써도 됨


def test_verify_mismatch(remote):
    src, pinned = remote
    with pytest.raises(SnapshotError, match="고정 커밋"):
        verify_aosp_snapshot(src, pinned)                         # HEAD 는 later


def test_verify_dirty_tracked(remote):
    src, _ = remote
    head = git(src, "rev-parse", "HEAD")
    (src / "services/x/A.java").write_text("changed\n", encoding="utf-8")
    with pytest.raises(SnapshotError, match="로컬 수정"):
        verify_aosp_snapshot(src, head)
    assert (src / "services/x/A.java").read_text(encoding="utf-8") == "changed\n"   # 지우지 않음


def test_verify_dirty_untracked(remote):
    src, _ = remote
    head = git(src, "rev-parse", "HEAD")
    (src / "services/x/New.java").write_text("n\n", encoding="utf-8")
    with pytest.raises(SnapshotError, match="로컬 수정"):
        verify_aosp_snapshot(src, head)


def test_verify_not_git_or_missing(tmp_path):
    with pytest.raises(SnapshotError, match="없습니다"):
        verify_aosp_snapshot(tmp_path / "nope", "008444ab")
    (tmp_path / "plain").mkdir()
    with pytest.raises(SnapshotError, match="git rev-parse"):
        verify_aosp_snapshot(tmp_path / "plain", "008444ab")


def test_verify_requires_expected(remote):
    src, _ = remote
    with pytest.raises(SnapshotError, match="aosp_revision"):
        verify_aosp_snapshot(src, "")


# --- scripts/fetch_aosp_target.sh --------------------------------------------

def run_script(remote_dir: Path, pinned: str, dest: Path) -> subprocess.CompletedProcess:
    env = {**os.environ, "AOSP_URL": f"file://{remote_dir}", "AOSP_BRANCH": "test-release",
           "AOSP_COMMIT": pinned}
    return subprocess.run(["bash", str(SCRIPT), str(dest)], capture_output=True, text=True, env=env)


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash 필요")
def test_script_fresh_then_rerun(remote, tmp_path):
    src, pinned = remote
    dest = tmp_path / "aosp" / "frameworks" / "base"
    r = run_script(src, pinned, dest)
    assert r.returncode == 0, r.stderr
    assert "OK" in r.stdout
    assert git(dest, "rev-parse", "HEAD") == pinned
    assert not (dest / "other").exists()                          # sparse: services, core/java 만
    assert verify_aosp_snapshot(dest, pinned) == pinned
    r = run_script(src, pinned, dest)                             # 다시 실행해도 성공
    assert r.returncode == 0, r.stderr


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash 필요")
def test_script_stops_on_local_change(remote, tmp_path):
    src, pinned = remote
    dest = tmp_path / "base"
    assert run_script(src, pinned, dest).returncode == 0
    target = dest / "services/x/A.java"
    target.write_text("local edit\n", encoding="utf-8")
    r = run_script(src, pinned, dest)
    assert r.returncode != 0
    assert "로컬 수정" in r.stderr
    assert target.read_text(encoding="utf-8") == "local edit\n"   # 자동으로 지우지 않음
