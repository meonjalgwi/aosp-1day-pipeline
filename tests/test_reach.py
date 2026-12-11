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
    void otherPerm(int userId);
    void branch(boolean b);
    void mixedA(int x);
    void mixedB(int x);
    void typed(String s);
    void condExit(int x);
    void discard(int x);
    void reversed(int x);
    void allowThen(int x);
    void sanRaw(int userId);
    void sanAlias(int userId);
    void sysOnly(int x);
    void sysCond(boolean b);
    void sysAssert(int x);
    void twoSites(int x);
    void notWrapped(int x);
    void aliasReassign(int userId);
    void negOr(int x);
    void aliasIf(int userId);
    void aliasPlus(int userId);
    void aliasMulti(int userId);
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
        @Override public void otherPerm(int userId) {
            mContext.enforceCallingPermission("android.permission.X", "otherPerm");
            sinkUser(userId);
        }
        @Override public void branch(boolean b) {
            if (b) {
                mContext.enforceCallingPermission("android.permission.X", "branch");
            } else {
                sinkBranch();
            }
        }
        @Override public void mixedA(int x) {
            mContext.enforceCallingPermission("android.permission.X", "mixedA");
            shared(x);
        }
        @Override public void mixedB(int x) { shared(x); }
        @Override public void typed(String s) { viaString(); }
        public void typed(int s) { viaInt(); }
        @Override public void condExit(int x) {
            if (mContext.checkCallingPermission("android.permission.X") != PackageManager.PERMISSION_GRANTED) {
                throw new SecurityException("no");
            }
            sinkCond(x);
        }
        @Override public void discard(int x) {
            mContext.checkCallingPermission("android.permission.X");
            sinkDiscard(x);
        }
        @Override public void reversed(int x) {
            if (mContext.checkCallingPermission("android.permission.X") == PackageManager.PERMISSION_GRANTED) {
                return;
            }
            sinkRev(x);
        }
        @Override public void sanRaw(int userId) {
            int safeUser = mAm.handleIncomingUser(pid, uid, userId, false, ALLOW_NON_FULL, "s", null);
            sinkSanRaw(userId);
        }
        @Override public void sysOnly(int x) {
            checkCallerIsSystemOrSystemUiOrShell("sysOnly");
            sinkSys(x);
        }
        @Override public void sysAssert(int x) {
            assertCallerIsSystemOrSystemUiOrShell();
            sinkAssert(x);
        }
        @Override public void sysCond(boolean b) {
            if (b) {
                checkCallerIsSystemOrSystemUiOrShell("sysCond");
            }
            sinkSysCond();
        }
        @Override public void twoSites(int x) {
            if (x > 0) {
                mContext.enforceCallingPermission("android.permission.X", "twoSites");
                sameHelper(x);
                return;
            }
            sameHelper(x);
        }
        @Override public void sanAlias(int userId) {
            int safeUser = mAm.handleIncomingUser(pid, uid, userId, false, ALLOW_NON_FULL, "s", null);
            int u = safeUser;
            sinkSanAlias(u);
        }
        @Override public void notWrapped(int x) {
            if (!(mContext.checkCallingPermission("android.permission.X") == PackageManager.PERMISSION_GRANTED)) {
                sinkNotWrapped(x);
            }
        }
        @Override public void aliasReassign(int userId) {
            int u = mAm.handleIncomingUser(pid, uid, userId, false, ALLOW_NON_FULL, "s", null);
            u = userId;
            sinkAliasReassign(u);
        }
        @Override public void negOr(int x) {
            if (!(mContext.checkCallingOrSelfPermission("android.permission.Y") == PackageManager.PERMISSION_GRANTED
                    || mContext.checkCallingPermission("android.permission.X") == PackageManager.PERMISSION_GRANTED)) {
                sinkNegOr(x);
            }
        }
        @Override public void aliasIf(int userId) {
            int u = mAm.handleIncomingUser(pid, uid, userId, false, ALLOW_NON_FULL, "s", null);
            if (flag) u = userId;
            sinkAliasIf(u);
        }
        @Override public void aliasPlus(int userId) {
            int u = mAm.handleIncomingUser(pid, uid, userId, false, ALLOW_NON_FULL, "s", null);
            u += off;
            sinkAliasPlus(u);
        }
        @Override public void aliasMulti(int userId) {
            int u = mAm.handleIncomingUser(pid, uid, userId, false, ALLOW_NON_FULL, "s", null);
            u =
                userId;
            sinkAliasMulti(u);
        }
        @Override public void allowThen(int x) {
            if (mContext.checkCallingPermission("android.permission.X") == PackageManager.PERMISSION_GRANTED) {
                sinkAllow(x);
            }
        }
    }
    void helper(int x) { sink(x); }
    void helper2(int x) { sink2(x); }
    void internal() { sink3(); }
    void onlyInternal() { sink4(); }
    void shared(int x) { sinkShared(x); }
    void sameHelper(int x) { sinkSame(x); }
    void viaString() { sinkS(); }
    void viaInt() { sinkI(); }
    void sink(int x) {}
    void sink2(int x) {}
    void sink3() {}
    void sink4() {}
    void sinkUser(int u) {}
    void sinkBranch() {}
    void sinkShared(int x) {}
    void sinkS() {}
    void sinkI() {}
    void sinkCond(int x) {}
    void sinkDiscard(int x) {}
    void sinkRev(int x) {}
    void sinkAllow(int x) {}
    void sinkSanRaw(int u) {}
    void sinkSanAlias(int u) {}
    void sinkNotWrapped(int x) {}
    void sinkAliasReassign(int u) {}
    void sinkNegOr(int x) {}
    void sinkAliasIf(int u) {}
    void sinkAliasPlus(int u) {}
    void sinkAliasMulti(int u) {}
}
"""

F = "services/core/java/com/android/server/FooService.java"
PERM = {"PERMISSION"}


@pytest.fixture()
def tree(tmp_path: Path) -> Path:
    (tmp_path / "core/java/android/app").mkdir(parents=True)
    (tmp_path / "core/java/android/app/IFoo.aidl").write_text(AIDL)
    d = tmp_path / "services/core/java/com/android/server"
    d.mkdir(parents=True)
    (d / "FooService.java").write_text(SVC)
    return tmp_path


@pytest.fixture()
def ra(tree: Path) -> ReachAnalyzer:
    return ReachAnalyzer(tree, scan_globs=["services/*/java/com/android/server/**/*.java"],
                         aidl_globs=["core/java/android/**/*.aidl"])


def _line(root: Path, text: str) -> int:
    src = (root / F).read_text().splitlines()
    return next(i + 1 for i, s in enumerate(src) if text in s)


def test_aidl_arity_and_types(tree: Path):
    a = AidlIndex(tree, ["core/java/android/**/*.aidl"])
    assert a.has("IFoo", "openCall", 1) and not a.has("IFoo", "openCall", 2)
    assert a.has("IFoo", "pair", 2)   # 제네릭 안 쉼표는 세지 않음
    assert a.sigs[("IFoo", "pair")] == {("Map", "int")}


def test_open_guarded_none(tree: Path, ra: ReachAnalyzer):
    r = ra.analyze(F, "helper", _line(tree, "sink(x);"), PERM)
    assert r.status == "resolved"
    assert [h.method.split("(")[0] for h in r.paths[0]] == ["openCall", "helper"]
    g = ra.analyze(F, "helper2", _line(tree, "sink2(x);"), PERM)
    assert g.status == "guarded" and g.entry_guarded_paths == 1 and g.guard_stopped_paths == 0
    assert ra.analyze(F, "onlyInternal", _line(tree, "sink4();"), PERM).status == "none"


def test_overload_with_other_arity_is_not_entry(tree: Path, ra: ReachAnalyzer):
    assert ra.analyze(F, "internal", _line(tree, "sink3();"), PERM).status == "none"


def test_unrelated_guard_type_is_not_protection(tree: Path, ra: ReachAnalyzer):
    # Cross-user 검사가 필요한 후보 앞에 권한 검사만 있음 → 보호 아님
    r = ra.analyze(F, "otherPerm", _line(tree, "sinkUser(userId);"), {"CROSS_USER"})
    # 보호(guarded)는 아니지만 진입점이 권한을 요구하므로 일반 앱 경로는 아님 → restricted
    assert r.status == "restricted"
    assert any("유형 불일치" in x for x in r.paths[0][0].other_checks)
    assert r.to_dict()["entry_restrictions"]
    # 사전 조건·API 교체 후보(required=빈 집합)는 어떤 Guard 도 보호(guarded)로 보지 않음.
    # 다만 진입점이 권한을 요구하면 restricted
    r2 = ra.analyze(F, "helper2", _line(tree, "sink2(x);"), set())
    assert r2.status == "restricted" and not any(h.guards for p in r2.paths for h in p)


def test_guard_in_other_branch_is_not_protection(tree: Path, ra: ReachAnalyzer):
    r = ra.analyze(F, "branch", _line(tree, "sinkBranch();"), PERM)
    assert r.status == "resolved"
    assert any("분기 밖" in x for x in r.paths[0][0].other_checks)


def test_condition_guard_with_early_exit(tree: Path, ra: ReachAnalyzer):
    assert ra.analyze(F, "condExit", _line(tree, "sinkCond(x);"), PERM).status == "guarded"


def test_mixed_guarded_and_open_paths(tree: Path, ra: ReachAnalyzer):
    r = ra.analyze(F, "shared", _line(tree, "sinkShared(x);"), PERM).to_dict()
    assert r["status"] == "resolved"
    assert r["open_paths"] == 1 and r["entry_guarded_paths"] == 1 and r["entry_paths"] == 2
    assert [h["method"].split("(")[0] for h in r["call_path"]] == ["mixedB", "shared"]   # 열린 경로를 대표로


def test_same_arity_overload_with_other_type_is_not_entry(tree: Path, ra: ReachAnalyzer):
    assert ra.analyze(F, "viaString", _line(tree, "sinkS();"), PERM).status == "resolved"
    assert ra.analyze(F, "viaInt", _line(tree, "sinkI();"), PERM).status == "none"


def test_annotate_drop(tree: Path, ra: ReachAnalyzer):
    perm = {"kind": "guard", "guard_types": ["PERMISSION"]}
    cands = [
        {"id": "a", "file": F, "method": "helper(int)", "line": _line(tree, "sink(x);"), "missing_check": perm},
        {"id": "b", "file": F, "method": "helper2(int)", "line": _line(tree, "sink2(x);"), "missing_check": perm},
        {"id": "c", "file": F, "method": "onlyInternal()", "line": _line(tree, "sink4();"), "missing_check": perm},
        {"id": "d", "file": F, "method": "missing()", "line": 1, "missing_check": perm},
        {"id": "e", "file": F, "method": "helper2(int)", "line": _line(tree, "sink2(x);"),
         "missing_check": {"kind": "precondition", "predicate_apis": ["isFoo"]}},
    ]
    kept, stats = annotate(cands, ra, drop=True)
    assert [c["id"] for c in kept] == ["a", "d", "e"]          # unknown 은 남기고, 사전 조건 후보는 권한 검사로 안 빠짐
    assert kept[0]["reachability"] == "resolved" and kept[0]["call_path"]
    assert kept[1]["reachability"] == "unknown"
    assert stats["dropped"] == 2


def test_discarded_result_is_not_protection(tree: Path, ra: ReachAnalyzer):
    # returns_result 인 checkCallingPermission 의 반환값을 버림 → 보호 아님 (#65 2차 리뷰)
    r = ra.analyze(F, "discard", _line(tree, "sinkDiscard(x);"), PERM)
    assert r.status == "resolved"
    assert any("반환값 버림" in x for x in r.paths[0][0].other_checks)


def test_reversed_condition_is_not_protection(tree: Path, ra: ReachAnalyzer):
    # 허용(GRANTED)일 때 return → 권한이 없을 때 Sink 실행 → 보호 아님
    r = ra.analyze(F, "reversed", _line(tree, "sinkRev(x);"), PERM)
    assert r.status == "resolved"
    assert any("조건 방향" in x for x in r.paths[0][0].other_checks)


def test_allow_condition_with_sink_in_then_is_protection(tree: Path, ra: ReachAnalyzer):
    assert ra.analyze(F, "allowThen", _line(tree, "sinkAllow(x);"), PERM).status == "guarded"


def test_sanitizer_raw_input_is_not_protection(tree: Path, ra: ReachAnalyzer):
    # 정제 결과(safeUser)가 아니라 원래 입력(userId)을 Sink 에 씀 → 보호 아님 (#65 3차 리뷰)
    r = ra.analyze(F, "sanRaw", _line(tree, "sinkSanRaw(userId);"), {"CROSS_USER"})
    assert r.status == "resolved"
    assert any("정제 결과가 Sink 에 쓰이지 않음" in x for x in r.paths[0][0].other_checks)


def test_sanitizer_result_alias_is_protection(tree: Path, ra: ReachAnalyzer):
    assert ra.analyze(F, "sanAlias", _line(tree, "sinkSanAlias(u);"), {"CROSS_USER"}).status == "guarded"


def test_entry_caller_restriction_is_restricted(tree: Path, ra: ReachAnalyzer):
    # 사전에 없는 checkCallerIsSystem* 이 진입점 첫머리에 있으면 restricted (일반 앱 진입 불가)
    r = ra.analyze(F, "sysOnly", _line(tree, "sinkSys(x);"), {"URI_PERMISSION"}).to_dict()
    assert r["status"] == "restricted" and r["restricted_paths"] == 1 and r["open_paths"] == 0
    assert any("checkCallerIsSystemOrSystemUiOrShell" in w for w in r["entry_restrictions"])


def test_conditional_caller_check_is_not_restriction(tree: Path, ra: ReachAnalyzer):
    # 분기 안에서만 실행되는 제한은 인정하지 않음
    assert ra.analyze(F, "sysCond", _line(tree, "sinkSysCond();"), {"URI_PERMISSION"}).status == "resolved"


def test_same_caller_guarded_and_open_sites(tree: Path, ra: ReachAnalyzer):
    # 한 호출자 안에 보호된 호출과 열린 호출이 함께 있으면 열린 경로를 놓치지 않음 (#65 4차 리뷰)
    r = ra.analyze(F, "sameHelper", _line(tree, "sinkSame(x);"), PERM).to_dict()
    assert r["status"] == "resolved"
    assert r["open_paths"] == 1 and r["entry_guarded_paths"] == 1


def test_assert_style_caller_restriction(tree: Path, ra: ReachAnalyzer):
    # android17 은 checkCallerIs* 가 assertCallerIs* 로 바뀜
    r = ra.analyze(F, "sysAssert", _line(tree, "sinkAssert(x);"), {"URI_PERMISSION"}).to_dict()
    assert r["status"] == "restricted"


def test_negated_allow_comparison_is_not_protection(tree: Path, ra: ReachAnalyzer):
    # !(… == GRANTED) 는 거부일 때 참 → 권한 없을 때 Sink 실행 → 보호 아님 (#65 5차 리뷰)
    r = ra.analyze(F, "notWrapped", _line(tree, "sinkNotWrapped(x);"), PERM)
    assert r.status == "resolved"
    assert any("조건 방향" in x for x in r.paths[0][0].other_checks)


def test_reassigned_sanitizer_alias_is_not_protection(tree: Path, ra: ReachAnalyzer):
    # 정제 결과를 받은 변수에 원래 입력을 다시 넣으면 보호 아님 (#65 5차 리뷰)
    r = ra.analyze(F, "aliasReassign", _line(tree, "sinkAliasReassign(u);"), {"CROSS_USER"})
    assert r.status == "resolved"


def test_negated_or_condition_is_not_protection(tree: Path, ra: ReachAnalyzer):
    # !(A==G || B==G): 둘 다 없을 때 Sink 실행 → 방향 불명으로 보호 아님 (#65 6차 리뷰)
    r = ra.analyze(F, "negOr", _line(tree, "sinkNegOr(x);"), PERM)
    assert r.status == "resolved"
    assert any("조건 방향 불명" in x for x in r.paths[0][0].other_checks)


@pytest.mark.parametrize("method,sink", [("aliasIf", "sinkAliasIf(u);"), ("aliasPlus", "sinkAliasPlus(u);"),
                                         ("aliasMulti", "sinkAliasMulti(u);")])
def test_modified_sanitizer_result_is_not_protection(tree: Path, ra: ReachAnalyzer, method: str, sink: str):
    # if 안 재대입·복합 대입·여러 줄 대입 → 정제 결과로 보지 않음 (#65 6차 리뷰)
    assert ra.analyze(F, method, _line(tree, sink), {"CROSS_USER"}).status == "resolved"
