"""M3 도달성 필터 (aosp1day/analysis/reach.py)."""
from pathlib import Path

import pytest

pytest.importorskip("tree_sitter_java")

from aosp1day.analysis.reach import AidlIndex, ReachAnalyzer, annotate  # noqa: E402

AIDL = """package android.app;
interface IFoo {
    void openCall(int x);
    void guardedCall(int x);
    oneway void pair(in Map<String, int> a, int b);
}
"""

SVC = """package com.android.server;
public class FooService {
    final class BinderImpl extends IFoo.Stub {
        @Override public void openCall(int x) { helper(x); }
        @Override public void guardedCall(int x) {
            mContext.enforceCallingPermission("android.permission.X", "guardedCall");
            helper2(x);
        }
        public void openCall(int x, int y) { internal(); }
    }
    void helper(int x) { sink(x); }
    void helper2(int x) { sink2(x); }
    void internal() { sink3(); }
    void onlyInternal() { sink4(); }
    void sink(int x) {}
    void sink2(int x) {}
    void sink3() {}
    void sink4() {}
}
"""


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    (tmp_path / "core/java/android/app").mkdir(parents=True)
    (tmp_path / "core/java/android/app/IFoo.aidl").write_text(AIDL)
    d = tmp_path / "services/core/java/com/android/server"
    d.mkdir(parents=True)
    (d / "FooService.java").write_text(SVC)
    return tmp_path


def _ra(root: Path) -> ReachAnalyzer:
    return ReachAnalyzer(root, scan_globs=["services/*/java/com/android/server/**/*.java"],
                         aidl_globs=["core/java/android/**/*.aidl"])


def _line(root: Path, text: str) -> int:
    src = (root / "services/core/java/com/android/server/FooService.java").read_text().splitlines()
    return next(i + 1 for i, s in enumerate(src) if text in s)


F = "services/core/java/com/android/server/FooService.java"


def test_aidl_arity(tree: Path):
    a = AidlIndex(tree, ["core/java/android/**/*.aidl"])
    assert a.has("IFoo", "openCall", 1) and not a.has("IFoo", "openCall", 2)
    assert a.has("IFoo", "pair", 2)   # 제네릭 안 쉼표는 세지 않음


def test_open_guarded_none(tree: Path):
    ra = _ra(tree)
    r = ra.analyze(F, "helper", _line(tree, "sink(x);"))
    assert r.status == "resolved"
    assert [h.method.split("(")[0] for h in r.paths[0]] == ["openCall", "helper"]
    assert ra.analyze(F, "helper2", _line(tree, "sink2(x);")).status == "guarded"
    assert ra.analyze(F, "onlyInternal", _line(tree, "sink4();")).status == "none"


def test_overload_with_other_arity_is_not_entry(tree: Path):
    # openCall(int,int) 은 AIDL 에 없는 오버로드 → 진입점 아님 → 경로 없음
    assert _ra(tree).analyze(F, "internal", _line(tree, "sink3();")).status == "none"


def test_annotate_drop(tree: Path):
    cands = [
        {"id": "a", "file": F, "method": "helper(int)", "line": _line(tree, "sink(x);")},
        {"id": "b", "file": F, "method": "helper2(int)", "line": _line(tree, "sink2(x);")},
        {"id": "c", "file": F, "method": "onlyInternal()", "line": _line(tree, "sink4();")},
        {"id": "d", "file": F, "method": "missing()", "line": 1},
    ]
    kept, stats = annotate(cands, _ra(tree), drop=True)
    assert [c["id"] for c in kept] == ["a", "d"]          # unknown 은 남긴다
    assert kept[0]["reachability"] == "resolved" and kept[0]["call_path"]
    assert kept[1]["reachability"] == "unknown"
    assert stats["dropped"] == 2
