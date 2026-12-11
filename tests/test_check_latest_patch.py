"""scripts/check_latest_patch.py — tmp_path 의 가짜 소스·patterns 로 판정 4종, 1단계 위임, git 객체 읽기."""
from __future__ import annotations

import importlib.util
import json
import shutil
import subprocess
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")  # analysis 선택 의존성 (pip install -e ".[analysis]")

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("check_latest_patch", ROOT / "scripts" / "check_latest_patch.py")
clp = importlib.util.module_from_spec(spec)
spec.loader.exec_module(clp)

CVE = "CVE-0000-0001"
REL = "svc/Svc.java"

# 가짜 Android 소스: target 이 원래 패치된 메서드
PATCHED_SRC = """package x;
class Svc {
    void target(int a) {
        enforceX(a);
        doSink(a);
    }
    void enforceX(int a) {}
    void doSink(int a) {}
}
"""
UNPATCHED_SRC = """package x;
class Svc {
    void target(int a) {
        doSink(a);
    }
    void doSink(int a) {}
}
"""
RENAMED_SRC = """package x;
class Svc {
    void renamedTarget(int a) {
        enforceX(a);
    }
    void enforceX(int a) {}
}
"""
DELEGATE_SRC = """package x;
class Svc {
    class Stub {
        void target(Object p) {
            Svc.this.target(p);
        }
    }
    private void target(Object p) {
        if (p != null &&
                p.isBad()) {
            return;
        }
    }
}
"""


def _guard_pattern(non_java: bool = False) -> dict:
    files = [REL] + (["svc/ISvc.aidl"] if non_java else [])
    return {
        "patch": {"changed_files": files},
        "vuln_pattern": {"pattern_type": "GUARD_ADDITION",
                         "guard": {"locations": [{"file": REL, "method": "target(int)", "api": "enforceX",
                                                  "snippet": "enforceX(a)"}]}},
        "analysis": {"changes": [{"file": REL, "class": "Svc", "signature": "target(int)", "status": "modified"}]},
    }


def _repo(tmp_path: Path, pattern: dict, java: str | None, candidates: list[dict] | None = None) -> tuple[Path, Path]:
    """가짜 리포 루트와 가짜 aosp 루트 (git 아님 → 작업 트리에 없으면 missing)."""
    root = tmp_path / "repo"
    (root / "patterns").mkdir(parents=True)
    (root / "patterns" / f"{CVE}.json").write_text(json.dumps(pattern), encoding="utf-8")
    (root / "sources" / CVE).mkdir(parents=True)
    (root / "sources" / CVE / "source.json").write_text(json.dumps({"change_id": "Ifake"}), encoding="utf-8")
    (root / "examples/output" / CVE).mkdir(parents=True)
    (root / "examples/output" / CVE / "candidates.json").write_text(
        json.dumps({"aosp_revision": "", "candidates": candidates or []}), encoding="utf-8")
    aosp = tmp_path / "aosp"
    aosp.mkdir()
    if java is not None:
        (aosp / "svc").mkdir()
        (aosp / REL).write_text(java, encoding="utf-8")
    return root, aosp


def _cand(method: str) -> dict:
    return {"id": f"{CVE}:x", "location": {"file": REL, "method": method}}


def test_patched(tmp_path: Path) -> None:
    root, aosp = _repo(tmp_path, _guard_pattern(non_java=True), PATCHED_SRC, [_cand("doSink(int)")])
    r = clp.check_cve(CVE, root, aosp, "rev")
    assert r["verdict"] == "반영됨"
    assert r["rule_hits_at_original"] == 0 and r["change_id"] == "Ifake"
    (check,) = r["checks"]
    assert check["method_found"] and check["source"] == "worktree"
    assert check["added_code"] == {"kind": "guard", "expected": "enforceX", "found": "enforceX(a)", "line": 4,
                                   "checked_in": "same_method", "delegate": None}
    assert "판정에서 뺀 .java 가 아닌 파일: svc/ISvc.aidl" in r["notes"]
    assert r["generated_by"] == "scripts/check_latest_patch.py"


def test_unpatched_suspect_hides_location(tmp_path: Path) -> None:
    root, aosp = _repo(tmp_path, _guard_pattern(), UNPATCHED_SRC)
    r = clp.check_cve(CVE, root, aosp, "rev")
    assert r["verdict"] == "미반영 의심"
    # L5: 위치·줄·원문을 남기지 않음
    assert r["checks"] == [] and r["notes"] == [clp.L5_NOTE]
    assert "Svc.java" not in json.dumps(r, ensure_ascii=False)


def test_method_missing_is_unknown(tmp_path: Path) -> None:
    root, aosp = _repo(tmp_path, _guard_pattern(), RENAMED_SRC)
    r = clp.check_cve(CVE, root, aosp, "rev")
    assert r["verdict"] == "확인 불가"
    assert r["checks"][0]["method_found"] is False


def test_file_missing_everywhere_is_unknown(tmp_path: Path) -> None:
    root, aosp = _repo(tmp_path, _guard_pattern(), None)   # 작업 트리에도 없고 git 저장소도 아님
    r = clp.check_cve(CVE, root, aosp, "rev")
    assert r["verdict"] == "확인 불가"
    assert r["checks"][0]["source"] == "missing"
    assert any("작업 트리·git 객체 모두에 없는 파일" in n for n in r["notes"])


def test_mismatch_when_code_present_but_candidate_at_original(tmp_path: Path) -> None:
    root, aosp = _repo(tmp_path, _guard_pattern(), PATCHED_SRC, [_cand("target(int)")])
    r = clp.check_cve(CVE, root, aosp, "rev")
    assert r["verdict"] == "불일치"
    assert r["rule_hits_at_original"] == 1


def test_delegate_one_hop(tmp_path: Path) -> None:
    pattern = {
        "patch": {"changed_files": [REL]},
        "vuln_pattern": {"pattern_type": "PRECONDITION_ADDITION",
                         "precondition": [{"file": REL, "method": "target(Object)", "text": "p != null && p.isBad()"}]},
        "analysis": {"changes": [{"file": REL, "class": "Svc.Stub", "signature": "target(Object)",
                                  "status": "modified"}]},
    }
    root, aosp = _repo(tmp_path, pattern, DELEGATE_SRC)
    r = clp.check_cve(CVE, root, aosp, "rev")
    assert r["verdict"] == "반영됨"
    added = r["checks"][0]["added_code"]
    assert r["checks"][0]["method"] == "Svc.Stub.target(Object)"
    assert added["checked_in"] == "delegate_1hop" and added["delegate"] == "Svc.target(Object)"
    assert added["line"] == 9   # 줄바꿈·공백이 달라도 정규화해서 찾음
    assert any("같은 파일 메서드에서 찾음" in n for n in r["notes"])


def test_api_replacement_needs_same_argc(tmp_path: Path) -> None:
    java = """package x;
class Svc {
    void target(int a) {
        read(a);
    }
    void read(int a) {}
}
"""
    pattern = {
        "patch": {"changed_files": [REL]},
        "vuln_pattern": {"pattern_type": "API_REPLACEMENT",
                         "safe_api": [{"file": REL, "method": "target(int)", "name": "read", "argc": 2,
                                       "snippet": "read(a, b)"}]},
        "analysis": {"changes": [{"file": REL, "class": "Svc", "signature": "target(int)", "status": "modified"}]},
    }
    root, aosp = _repo(tmp_path, pattern, java)
    assert clp.check_cve(CVE, root, aosp, "rev")["verdict"] == "미반영 의심"   # 이름은 같지만 인자 수가 다름


def _git(cwd: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(cwd), *args], check=True, capture_output=True, text=True).stdout.strip()


def test_git_object_read_and_main(tmp_path: Path) -> None:
    """작업 트리에 없는 파일(sparse checkout 밖)은 git 객체에서 읽고 source = git_object."""
    if shutil.which("git") is None:
        pytest.skip("git 없음")
    root, aosp = _repo(tmp_path, _guard_pattern(), PATCHED_SRC)
    (aosp / "other").mkdir()
    (aosp / "other/Keep.java").write_text("class Keep {}\n", encoding="utf-8")
    _git(aosp, "init", "-q")
    _git(aosp, "-c", "user.email=t@example.com", "-c", "user.name=t", "add", ".")
    _git(aosp, "-c", "user.email=t@example.com", "-c", "user.name=t", "commit", "-q", "-m", "fake")
    try:
        _git(aosp, "sparse-checkout", "set", "other")
    except subprocess.CalledProcessError:
        pytest.skip("git sparse-checkout 을 쓸 수 없음")
    assert not (aosp / REL).exists()
    head = _git(aosp, "rev-parse", "HEAD")

    assert clp.main(["--root", str(root), "--aosp-root", str(aosp), "--revision", head, "--cve", CVE]) == 0
    r = json.loads((root / "examples/output" / CVE / "latest_check.json").read_text(encoding="utf-8"))
    assert r["verdict"] == "반영됨" and r["aosp_revision"] == head
    assert r["checks"][0]["source"] == "git_object"

    # revision 이 다르면 중단 (결과 파일을 새로 쓰지 않음)
    (root / "examples/output" / CVE / "latest_check.json").unlink()
    assert clp.main(["--root", str(root), "--aosp-root", str(aosp), "--revision", "1234567", "--cve", CVE]) == 2
    assert not (root / "examples/output" / CVE / "latest_check.json").exists()


def _set_candidate_revision(root: Path, revision: str) -> None:
    path = root / "examples/output" / CVE / "candidates.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["aosp_revision"] = revision
    path.write_text(json.dumps(doc), encoding="utf-8")


def test_candidate_revision_mismatch_is_not_patched(tmp_path: Path) -> None:
    """#59 리뷰: 후보가 다른 revision 을 스캔한 것이면 후보 0건이어도 '반영됨' 이 아님 (C 판단 불가)."""
    root, aosp = _repo(tmp_path, _guard_pattern(), PATCHED_SRC)      # 추가 코드 있음, 원래 위치 후보 0건
    _set_candidate_revision(root, "other0000000000")
    r = clp.check_cve(CVE, root, aosp, "rev")
    assert r["verdict"] != "반영됨" and r["verdict"] == "확인 불가"
    assert r["rule_hits_at_original"] is None
    assert any("후보 수를 판정에 쓰지 않음" in n and "other0000000" in n for n in r["notes"])


def test_candidate_revision_same_keeps_result(tmp_path: Path) -> None:
    """같은 revision 이면 revision 을 비워 둔 기존 결과와 같다."""
    root, aosp = _repo(tmp_path, _guard_pattern(), PATCHED_SRC)
    before = clp.check_cve(CVE, root, aosp, "rev")
    _set_candidate_revision(root, "rev")
    after = clp.check_cve(CVE, root, aosp, "rev")
    assert after == before and after["verdict"] == "반영됨" and after["rule_hits_at_original"] == 0
